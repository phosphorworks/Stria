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
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <istream>
#include <limits>
#include <memory>
#include <optional>
#include <ostream>
#include <span>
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

bool extractRange(const JsonValue& params, LspRange& rangeOut)
{
    const JsonValue* rangeObj = params.find("range");
    if (rangeObj == nullptr || rangeObj->kind != JsonValue::Kind::Object) {
        return false;
    }
    const JsonValue* startObj = rangeObj->find("start");
    const JsonValue* endObj = rangeObj->find("end");
    if (startObj == nullptr || startObj->kind != JsonValue::Kind::Object || endObj == nullptr
        || endObj->kind != JsonValue::Kind::Object) {
        return false;
    }
    auto readPos = [](const JsonValue& obj, LspPosition& posOut) -> bool {
        const JsonValue* lv = obj.find("line");
        const JsonValue* cv = obj.find("character");
        if (lv == nullptr || cv == nullptr) {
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
        return toU32(lv, posOut.line) && toU32(cv, posOut.character);
    };
    return readPos(*startObj, rangeOut.start) && readPos(*endObj, rangeOut.end);
}

bool posLess(LspPosition a, LspPosition b)
{
    return a.line < b.line || (a.line == b.line && a.character < b.character);
}

bool rangesOverlap(const LspRange& a, const LspRange& b)
{
    return !posLess(a.end, b.start) && !posLess(b.end, a.start);
}

bool extractQuotedAfter(std::string_view text, std::string_view prefix, std::string& out)
{
    const size_t pos = text.find(prefix);
    if (pos == std::string_view::npos) {
        return false;
    }
    const size_t start = pos + prefix.size();
    const size_t end = text.find('\'', start);
    if (end == std::string_view::npos || end <= start) {
        return false;
    }
    out.assign(text.substr(start, end - start));
    return true;
}

uint32_t findFnCloseParenEnd(const SourceFile& sf, uint32_t fnStartOff, uint32_t bodyStartOff)
{
    const std::string_view text = sf.content;
    const size_t limit = std::min<size_t>(bodyStartOff, text.size());
    size_t i = std::min<size_t>(fnStartOff, limit);
    uint32_t bracketDepth = 0;
    uint32_t parenDepth = 0;
    bool inParams = false;
    while (i < limit) {
        const char ch = text[i];
        if (ch == '/' && i + 1 < limit && text[i + 1] == '/') {
            i += 2;
            while (i < limit && text[i] != '\n') {
                ++i;
            }
            continue;
        }
        if (ch == '"' || ch == '\'') {
            const char q = ch;
            ++i;
            while (i < limit && text[i] != q) {
                if (text[i] == '\\' && i + 1 < limit) {
                    i += 2;
                } else {
                    ++i;
                }
            }
            if (i < limit) {
                ++i;
            }
            continue;
        }
        if (!inParams) {
            if (ch == '[') {
                ++bracketDepth;
            } else if (ch == ']' && bracketDepth > 0) {
                --bracketDepth;
            } else if (ch == '(' && bracketDepth == 0) {
                inParams = true;
                parenDepth = 1;
            }
        } else {
            if (ch == '(') {
                ++parenDepth;
            } else if (ch == ')') {
                --parenDepth;
                if (parenDepth == 0) {
                    return static_cast<uint32_t>(i + 1);
                }
            }
        }
        ++i;
    }
    return bodyStartOff;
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
    case NodeKind::CapHandlerDecl:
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

inline constexpr int64_t kFastDidChangeThresholdMs = 150;
inline constexpr size_t kLargeFileBytes = 80U * 1024U; // 80 KiB
inline constexpr size_t kLargeFileLines = 2000U;

uint64_t hashContent(std::string_view text)
{
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : text) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

bool isLargeBuffer(std::string_view text)
{
    if (text.size() > kLargeFileBytes) {
        return true;
    }
    size_t lines = 1U;
    for (char c : text) {
        if (c == '\n') {
            ++lines;
            if (lines > kLargeFileLines) {
                return true;
            }
        }
    }
    return false;
}

size_t countDiagErrors(const DiagSink& diags)
{
    size_t n = 0;
    for (const auto& d : diags.diagnostics()) {
        if (d.severity == Severity::Error) {
            ++n;
        }
    }
    return n;
}

uint32_t positionToOffsetInText(std::string_view text, uint32_t line0, uint32_t char0)
{
    const size_t total = text.size();
    uint32_t curLine = 0;
    size_t lineStart = 0;
    while (curLine < line0 && lineStart < total) {
        const size_t nl = text.find('\n', lineStart);
        if (nl == std::string_view::npos) {
            return static_cast<uint32_t>(total);
        }
        lineStart = nl + 1U;
        ++curLine;
    }
    if (curLine < line0) {
        return static_cast<uint32_t>(total);
    }
    size_t lineEnd = text.find('\n', lineStart);
    if (lineEnd == std::string_view::npos) {
        lineEnd = total;
    }
    while (lineEnd > lineStart && (text[lineEnd - 1U] == '\r' || text[lineEnd - 1U] == '\n')) {
        --lineEnd;
    }
    size_t cur = lineStart;
    uint32_t units = 0;
    while (cur < lineEnd && units < char0) {
        const unsigned char b = static_cast<unsigned char>(text[cur]);
        if (b < 0x80U) {
            cur += 1U;
            units += 1U;
        } else if ((b & 0xE0U) == 0xC0U) {
            cur = std::min<size_t>(lineEnd, cur + 2U);
            units += 1U;
        } else if ((b & 0xF0U) == 0xE0U) {
            cur = std::min<size_t>(lineEnd, cur + 3U);
            units += 1U;
        } else if ((b & 0xF8U) == 0xF0U) {
            cur = std::min<size_t>(lineEnd, cur + 4U);
            units += 2U;
        } else {
            cur += 1U;
            units += 1U;
        }
    }
    return static_cast<uint32_t>(cur);
}

std::string formatAstType(const AstPool& ast, const StringPool& strings, NodeId tyNode)
{
    if (tyNode == kInvalidNode || tyNode >= ast.kinds.size()) {
        return {};
    }
    const NodeKind k = ast.kinds[tyNode];
    if (k == NodeKind::TypePath) {
        std::string out;
        if (ast.names[tyNode] != kInvalidSym) {
            out = std::string(strings.view(ast.names[tyNode]));
        }
        const uint32_t gs = ast.a[tyNode];
        const uint32_t gc = ast.b[tyNode];
        if (gc > 0U) {
            out.push_back('[');
            for (uint32_t i = 0; i < gc; ++i) {
                const uint64_t idx = static_cast<uint64_t>(gs) + static_cast<uint64_t>(i);
                if (idx >= ast.listPool.size()) {
                    break;
                }
                if (i > 0U) {
                    out += ", ";
                }
                const NodeId arg = ast.listPool[static_cast<size_t>(idx)];
                if (arg < ast.kinds.size() && ast.kinds[arg] == NodeKind::LiteralExpr
                    && ast.names[arg] != kInvalidSym) {
                    out += strings.view(ast.names[arg]);
                } else {
                    out += formatAstType(ast, strings, arg);
                }
            }
            out.push_back(']');
        }
        return out;
    }
    if (k == NodeKind::TypeView) {
        const bool isMut = (ast.flags[tyNode] & kFlagMut) != 0U;
        std::string out = isMut ? "view mut [" : "view [";
        out += formatAstType(ast, strings, ast.a[tyNode]);
        out.push_back(']');
        return out;
    }
    if (k == NodeKind::TypeArray) {
        std::string out = "[";
        out += formatAstType(ast, strings, ast.a[tyNode]);
        const NodeId lenNode = ast.b[tyNode];
        if (lenNode != kInvalidNode && lenNode < ast.kinds.size() && ast.names[lenNode] != kInvalidSym) {
            out += "; ";
            out += strings.view(ast.names[lenNode]);
        }
        out.push_back(']');
        return out;
    }
    if (k == NodeKind::TypeTuple) {
        std::string out = "(";
        const uint32_t ts = ast.a[tyNode];
        const uint32_t tc = ast.b[tyNode];
        for (uint32_t i = 0; i < tc; ++i) {
            const uint64_t idx = static_cast<uint64_t>(ts) + static_cast<uint64_t>(i);
            if (idx >= ast.listPool.size()) {
                break;
            }
            if (i > 0U) {
                out += ", ";
            }
            out += formatAstType(ast, strings, ast.listPool[static_cast<size_t>(idx)]);
        }
        out.push_back(')');
        return out;
    }
    if (k == NodeKind::TypeErrorUnion) {
        std::string out;
        const uint32_t ts = ast.a[tyNode];
        const uint32_t tc = ast.b[tyNode];
        for (uint32_t i = 0; i < tc; ++i) {
            const uint64_t idx = static_cast<uint64_t>(ts) + static_cast<uint64_t>(i);
            if (idx >= ast.listPool.size()) {
                break;
            }
            if (i > 0U) {
                out += " | ";
            }
            out += formatAstType(ast, strings, ast.listPool[static_cast<size_t>(idx)]);
        }
        return out;
    }
    if (k == NodeKind::TypeFn) {
        return "fn(...)";
    }
    return {};
}

std::string formatAstFnSig(const AstPool& ast, const StringPool& strings, NodeId fnNode)
{
    if (fnNode == kInvalidNode || fnNode >= ast.kinds.size() || ast.kinds[fnNode] != NodeKind::FnDecl) {
        return {};
    }
    std::string sig;
    if ((ast.flags[fnNode] & kFlagPub) != 0U) {
        sig += "pub ";
    }
    sig += "fn ";
    if (ast.names[fnNode] != kInvalidSym) {
        sig += strings.view(ast.names[fnNode]);
    }
    sig.push_back('(');
    const uint32_t ps = ast.a[fnNode];
    const uint32_t pc = ast.b[fnNode];
    bool firstParam = true;
    std::vector<std::string> needsList;
    std::vector<std::string> failsList;
    for (uint32_t i = 0; i < pc; ++i) {
        const uint64_t idx = static_cast<uint64_t>(ps) + static_cast<uint64_t>(i);
        if (idx >= ast.listPool.size()) {
            break;
        }
        const NodeId item = ast.listPool[static_cast<size_t>(idx)];
        if (item >= ast.kinds.size()) {
            continue;
        }
        if (ast.kinds[item] == NodeKind::Param) {
            if (!firstParam) {
                sig += ", ";
            }
            firstParam = false;
            const uint32_t pf = ast.flags[item];
            if ((pf & kFlagInout) != 0U) {
                sig += "inout ";
            } else if ((pf & kFlagMove) != 0U) {
                sig += "move ";
            } else if ((pf & kFlagIn) != 0U) {
                sig += "in ";
            }
            if (ast.names[item] != kInvalidSym) {
                sig += strings.view(ast.names[item]);
                sig += ": ";
            }
            sig += formatAstType(ast, strings, ast.a[item]);
        } else if (ast.kinds[item] == NodeKind::NeedsItem && ast.names[item] != kInvalidSym) {
            needsList.emplace_back(strings.view(ast.names[item]));
        } else if (ast.kinds[item] == NodeKind::FailsItem) {
            const std::string ft = formatAstType(ast, strings, ast.a[item]);
            if (!ft.empty()) {
                failsList.push_back(ft);
            }
        }
    }
    sig.push_back(')');
    if (ast.c[fnNode] != kInvalidNode) {
        const std::string retStr = formatAstType(ast, strings, ast.c[fnNode]);
        if (!retStr.empty()) {
            sig += " -> ";
            sig += retStr;
        }
    }
    if (!needsList.empty()) {
        sig += " needs ";
        for (size_t i = 0; i < needsList.size(); ++i) {
            if (i > 0U) {
                sig += ", ";
            }
            sig += needsList[i];
        }
    }
    if (!failsList.empty()) {
        sig += " fails ";
        for (size_t i = 0; i < failsList.size(); ++i) {
            if (i > 0U) {
                sig += " | ";
            }
            sig += failsList[i];
        }
    }
    return sig;
}

struct BuiltinMember
{
    std::string_view name;
    int kind; // LSP CompletionItemKind (2 Method, 3 Function, 20 EnumMember, 21 Constant, 25 TypeParameter)
    std::string_view detail;
};

// Built-in method tables aligned with `src/Sema.cpp`.
constexpr std::array<BuiltinMember, 13> kVecAllMethods = {{
    {"new", 2, "fn new() -> Vec[T]"},
    {"with_capacity", 2, "fn with_capacity(cap: usize) -> Vec[T] needs Alloc"},
    {"push", 2, "fn push(inout v: Vec[T], val: T) needs Alloc"},
    {"pop", 2, "fn pop(inout v: Vec[T]) -> Option[T]"},
    {"len", 2, "fn len(v: Vec[T]) -> usize"},
    {"capacity", 2, "fn capacity(v: Vec[T]) -> usize"},
    {"is_empty", 2, "fn is_empty(v: Vec[T]) -> bool"},
    {"clear", 2, "fn clear(inout v: Vec[T])"},
    {"reserve", 2, "fn reserve(inout v: Vec[T], additional: usize) needs Alloc"},
    {"resize", 2, "fn resize(inout v: Vec[T], new_len: usize, fill: T) needs Alloc"},
    {"extend_from_slice", 2, "fn extend_from_slice(inout v: Vec[T], src: view [T]) needs Alloc"},
    {"as_slice", 2, "fn as_slice(v: Vec[T]) -> view [T]"},
    {"as_mut_slice", 2, "fn as_mut_slice(inout v: Vec[T]) -> view mut [T]"},
}};

constexpr std::array<BuiltinMember, 7> kSliceAllMethods = {{
    {"len", 2, "fn len(s: view [T]) -> usize"},
    {"as_view", 2, "fn as_view(s: [T; N] | view [T]) -> view [T]"},
    {"as_mut", 2, "fn as_mut(inout arr: [T; N]) -> view mut [T]"},
    {"sub", 2, "fn sub(s: view [T], start: usize, end: usize) -> view [T]"},
    {"copy", 2, "fn copy(inout dst: view mut [T], src: view [T]) -> usize"},
    {"copy_at", 2, "fn copy_at(inout dst: view mut [T], dst_off: usize, src: view [T], src_off: usize, count: usize)"},
    {"fill", 2, "fn fill(inout dst: view mut [T], val: T)"},
}};

constexpr std::array<BuiltinMember, 10> kStringAllMethods = {{
    {"new", 2, "fn new() -> String"},
    {"with_capacity", 2, "fn with_capacity(cap: usize) -> String needs Alloc"},
    {"from_str", 2, "fn from_str(s: Str) -> String needs Alloc"},
    {"fmt", 2, "fn fmt(template: Str, args...) -> String needs Alloc"},
    {"push_str", 2, "fn push_str(inout s: String, part: Str) needs Alloc"},
    {"as_str", 2, "fn as_str(s: String) -> Str"},
    {"as_bytes", 2, "fn as_bytes(s: String) -> view [u8]"},
    {"len", 2, "fn len(s: String) -> usize"},
    {"is_empty", 2, "fn is_empty(s: String) -> bool"},
    {"clear", 2, "fn clear(inout s: String)"},
}};

constexpr std::array<BuiltinMember, 6> kTempVecAllMethods = {{
    {"new", 2, "fn new() -> TempVec[T] needs Scratch"},
    {"with_capacity", 2, "fn with_capacity(cap: usize) -> TempVec[T] needs Scratch"},
    {"push", 2, "fn push(inout v: TempVec[T], val: T) needs Scratch"},
    {"len", 2, "fn len(v: TempVec[T]) -> usize"},
    {"as_slice", 2, "fn as_slice(v: TempVec[T]) -> view [T]"},
    {"as_mut_slice", 2, "fn as_mut_slice(inout v: TempVec[T]) -> view mut [T]"},
}};

constexpr std::array<BuiltinMember, 6> kTempStrAllMethods = {{
    {"new", 2, "fn new() -> TempStr needs Scratch"},
    {"from_str", 2, "fn from_str(s: Str) -> TempStr needs Scratch"},
    {"fmt", 2, "fn fmt(template: Str, args...) -> TempStr needs Scratch"},
    {"push_str", 2, "fn push_str(inout s: TempStr, part: Str) needs Scratch"},
    {"as_str", 2, "fn as_str(s: TempStr) -> Str"},
    {"len", 2, "fn len(s: TempStr) -> usize"},
}};

constexpr std::array<BuiltinMember, 2> kBumpArenaAllMethods = {{
    {"new", 2, "fn new(cap: usize) -> BumpArena needs Alloc"},
    {"reset", 2, "fn reset(inout arena: BumpArena)"},
}};

constexpr std::array<BuiltinMember, 2> kOptionMembers = {{
    {"Some", 20, "fn Some(val: T) -> Option[T]"},
    {"None", 20, "Option[T]"},
}};

constexpr std::array<BuiltinMember, 2> kTargetMembers = {{
    {"os", 21, "const os: TargetOs"},
    {"arch", 21, "const arch: TargetArch"},
}};

constexpr std::array<BuiltinMember, 5> kTargetOsMembers = {{
    {"Linux", 20, "TargetOs"},
    {"FreeBSD", 20, "TargetOs"},
    {"MacOS", 20, "TargetOs"},
    {"Windows", 20, "TargetOs"},
    {"Wasi", 20, "TargetOs"},
}};

constexpr std::array<BuiltinMember, 4> kTargetArchMembers = {{
    {"X86_64", 20, "TargetArch"},
    {"Aarch64", 20, "TargetArch"},
    {"Wasm32", 20, "TargetArch"},
    {"Wasm64", 20, "TargetArch"},
}};

constexpr std::array<BuiltinMember, 8> kTableMethods = {{
    {"len", 2, "fn len(tbl: Table) -> usize"},
    {"push", 2, "fn push(inout tbl: Table, row: Row) -> usize"},
    {"insert", 2, "fn insert(inout tbl: Table, row: Row) -> Id[Table] needs Alloc"},
    {"remove", 2, "fn remove(inout tbl: Table, id: Id[Table]) -> bool"},
    {"is_alive", 2, "fn is_alive(tbl: Table, id: Id[Table]) -> bool"},
    {"get", 2, "fn get(tbl: Table, id: Id[Table]) -> Option[Row]"},
    {"each", 2, "fn each(tbl: Table, body: fn(...))"},
    {"par_each", 2, "fn par_each(tbl: Table, body: par fn(...))"},
}};

constexpr std::array<BuiltinMember, 1> kFmtMethods = {{
    {"to", 3, "fn to(inout dst: view mut [u8], template: Str, args...) -> Option[usize]"},
}};

constexpr std::array<BuiltinMember, 10> kSysMethods = {{
    {"syscall0", 3, "fn syscall0(num: i64) -> i64"},
    {"syscall1", 3, "fn syscall1(num: i64, a0: i64) -> i64"},
    {"syscall2", 3, "fn syscall2(num: i64, a0: i64, a1: i64) -> i64"},
    {"syscall3", 3, "fn syscall3(num: i64, a0: i64, a1: i64, a2: i64) -> i64"},
    {"syscall4", 3, "fn syscall4(num: i64, a0: i64, a1: i64, a2: i64, a3: i64) -> i64"},
    {"syscall5", 3, "fn syscall5(num: i64, a0: i64, a1: i64, a2: i64, a3: i64, a4: i64) -> i64"},
    {"syscall6", 3, "fn syscall6(num: i64, a0: i64, a1: i64, a2: i64, a3: i64, a4: i64, a5: i64) -> i64"},
    {"slice_ptr", 3, "fn slice_ptr(s: view [u8]) -> i64"},
    {"mut_slice_ptr", 3, "fn mut_slice_ptr(s: view mut [u8]) -> i64"},
    {"cstr_ptr", 3, "fn cstr_ptr(s: CStr) -> i64"},
}};

constexpr std::array<BuiltinMember, 2> kIoMethods = {{
    {"println", 3, "fn println(value)"},
    {"print", 3, "fn print(value)"},
}};

constexpr std::array<BuiltinMember, 16> kAtomicAllMethods = {{
    {"new", 2, "fn new(val: T) -> Atomic[T]"},
    {"load", 2, "fn load(in a: Atomic[T], ord: AtomicOrder) -> T"},
    {"store", 2, "fn store(in a: Atomic[T], val: T, ord: AtomicOrder)"},
    {"swap", 2, "fn swap(in a: Atomic[T], val: T, ord: AtomicOrder) -> T"},
    {"fetch_add", 2, "fn fetch_add(in a: Atomic[T], val: T, ord: AtomicOrder) -> T"},
    {"fetch_sub", 2, "fn fetch_sub(in a: Atomic[T], val: T, ord: AtomicOrder) -> T"},
    {"fetch_and", 2, "fn fetch_and(in a: Atomic[T], val: T, ord: AtomicOrder) -> T"},
    {"fetch_or", 2, "fn fetch_or(in a: Atomic[T], val: T, ord: AtomicOrder) -> T"},
    {"fetch_xor", 2, "fn fetch_xor(in a: Atomic[T], val: T, ord: AtomicOrder) -> T"},
    {"fetch_min", 2, "fn fetch_min(in a: Atomic[T], val: T, ord: AtomicOrder) -> T"},
    {"fetch_max", 2, "fn fetch_max(in a: Atomic[T], val: T, ord: AtomicOrder) -> T"},
    {"compare_exchange", 2,
     "fn compare_exchange(in a: Atomic[T], expected: T, desired: T, succ: AtomicOrder, fail: AtomicOrder) -> bool"},
    {"compare_exchange_weak", 2,
     "fn compare_exchange_weak(in a: Atomic[T], expected: T, desired: T, succ: AtomicOrder, fail: AtomicOrder) -> "
     "bool"},
    {"fence", 2, "fn fence(ord: AtomicOrder)"},
    {"compiler_fence", 2, "fn compiler_fence(ord: AtomicOrder)"},
    {"spin_loop_hint", 2, "fn spin_loop_hint()"},
}};

constexpr std::array<BuiltinMember, 1> kWeakLockMethods = {{
    {"new", 2, "fn new(val: T) -> WeakLock[T]"},
}};

constexpr std::array<BuiltinMember, 3> kScopeMethods = {{
    {"spawn", 2, "fn spawn(h: ScopeHandle, body: par fn once()) -> Task[T]"},
    {"cancel", 2, "fn cancel(h: ScopeHandle)"},
    {"cancelled", 2, "fn cancelled(h: ScopeHandle) -> bool"},
}};

constexpr std::array<BuiltinMember, 1> kTaskMethods = {{
    {"join", 2, "fn join(move t: Task[T]) -> T"},
}};

constexpr std::array<BuiltinMember, 1> kThreadMethods = {{
    {"spawn", 2, "fn spawn(body: own fn once() -> T) -> JoinHandle[T] needs Threads"},
}};

constexpr std::array<BuiltinMember, 2> kJoinHandleMethods = {{
    {"join", 2, "fn join(move h: JoinHandle[T]) -> T"},
    {"is_finished", 2, "fn is_finished(in h: JoinHandle[T]) -> bool"},
}};

constexpr std::array<BuiltinMember, 9> kArcBoxMethods = {{
    {"new", 2, "fn new(val: T) -> ArcBox[T] needs Alloc"},
    {"clone", 2, "fn clone(in a: ArcBox[T]) -> ArcBox[T]"},
    {"downgrade", 2, "fn downgrade(in a: ArcBox[T]) -> WeakBox[T]"},
    {"strong_count", 2, "fn strong_count(in a: ArcBox[T]) -> usize"},
    {"weak_count", 2, "fn weak_count(in a: ArcBox[T]) -> usize"},
    {"ptr_eq", 2, "fn ptr_eq(in a: ArcBox[T], in b: ArcBox[T]) -> bool"},
    {"try_unwrap", 2, "fn try_unwrap(move a: ArcBox[T]) -> Option[T]"},
    {"with_ref", 2, "fn with_ref(in a: ArcBox[T], f: fn(in T) -> R) -> R"},
    {"with_mut", 2, "fn with_mut(inout a: ArcBox[T], f: fn mut(inout T) -> R) -> Option[R]"},
}};

constexpr std::array<BuiltinMember, 6> kWeakBoxMethods = {{
    {"new", 2, "fn new() -> WeakBox[T]"},
    {"clone", 2, "fn clone(in w: WeakBox[T]) -> WeakBox[T]"},
    {"upgrade", 2, "fn upgrade(in w: WeakBox[T]) -> Option[ArcBox[T]]"},
    {"strong_count", 2, "fn strong_count(in w: WeakBox[T]) -> usize"},
    {"weak_count", 2, "fn weak_count(in w: WeakBox[T]) -> usize"},
    {"ptr_eq", 2, "fn ptr_eq(in a: WeakBox[T], in b: WeakBox[T]) -> bool"},
}};

constexpr std::array<BuiltinMember, 3> kShaderMethods = {{
    {"dispatch_cpu", 3, "fn dispatch_cpu(compute_fn, ...)"},
    {"spirv", 3, "fn spirv(shader_fn) -> view [u32]"},
    {"Push", 25, "type Push[shader_fn]"},
}};

constexpr std::array<BuiltinMember, 8> kSampler2DMethods = {{
    {"sample", 3, "fn sample(tex: Sampler2D, uv: f32x2) -> f32x4"},
    {"sample_lod", 3, "fn sample_lod(tex: Sampler2D, uv: f32x2, lod: f32) -> f32x4"},
    {"sample_grad", 3, "fn sample_grad(tex: Sampler2D, uv: f32x2, ddx: f32x2, ddy: f32x2) -> f32x4"},
    {"sample_bias", 3, "fn sample_bias(tex: Sampler2D, uv: f32x2, bias: f32) -> f32x4"},
    {"gather", 3, "fn gather(tex: Sampler2D, uv: f32x2, comp: i32) -> f32x4"},
    {"texel_fetch", 3, "fn texel_fetch(tex: Sampler2D, coord: i32x2, lod: i32) -> f32x4"},
    {"size", 3, "fn size(tex: Sampler2D, lod: i32) -> i32x2"},
    {"query_levels", 3, "fn query_levels(tex: Sampler2D) -> u32"},
}};

constexpr std::array<BuiltinMember, 8> kSampler2DArrayMethods = {{
    {"sample", 3, "fn sample(tex: Sampler2DArray, uv: f32x2, layer: f32) -> f32x4"},
    {"sample_lod", 3, "fn sample_lod(tex: Sampler2DArray, uv: f32x2, layer: f32, lod: f32) -> f32x4"},
    {"sample_grad", 3, "fn sample_grad(tex: Sampler2DArray, uv: f32x3, ddx: f32x2, ddy: f32x2) -> f32x4"},
    {"sample_bias", 3, "fn sample_bias(tex: Sampler2DArray, uv: f32x3, bias: f32) -> f32x4"},
    {"gather", 3, "fn gather(tex: Sampler2DArray, uv: f32x3, comp: i32) -> f32x4"},
    {"texel_fetch", 3, "fn texel_fetch(tex: Sampler2DArray, coord: i32x3, lod: i32) -> f32x4"},
    {"size", 3, "fn size(tex: Sampler2DArray, lod: i32) -> i32x3"},
    {"query_levels", 3, "fn query_levels(tex: Sampler2DArray) -> u32"},
}};

constexpr std::array<BuiltinMember, 8> kTexture2DMethods = {{
    {"sample", 3, "fn sample(tex: Texture2D, samp: Sampler, uv: f32x2) -> f32x4"},
    {"sample_lod", 3, "fn sample_lod(tex: Texture2D, samp: Sampler, uv: f32x2, lod: f32) -> f32x4"},
    {"sample_grad", 3, "fn sample_grad(tex: Texture2D, samp: Sampler, uv: f32x2, ddx: f32x2, ddy: f32x2) -> f32x4"},
    {"sample_bias", 3, "fn sample_bias(tex: Texture2D, samp: Sampler, uv: f32x2, bias: f32) -> f32x4"},
    {"gather", 3, "fn gather(tex: Texture2D, samp: Sampler, uv: f32x2, comp: i32) -> f32x4"},
    {"texel_fetch", 3, "fn texel_fetch(tex: Texture2D, coord: i32x2, lod: i32) -> f32x4"},
    {"size", 3, "fn size(tex: Texture2D, lod: i32) -> u32x2"},
    {"query_levels", 3, "fn query_levels(tex: Texture2D) -> u32"},
}};

constexpr std::array<BuiltinMember, 7> kSampler3DMethods = {{
    {"sample", 3, "fn sample(tex: Sampler3D, uvw: f32x3) -> f32x4"},
    {"sample_lod", 3, "fn sample_lod(tex: Sampler3D, uvw: f32x3, lod: f32) -> f32x4"},
    {"sample_grad", 3, "fn sample_grad(tex: Sampler3D, uvw: f32x3, ddx: f32x3, ddy: f32x3) -> f32x4"},
    {"sample_bias", 3, "fn sample_bias(tex: Sampler3D, uvw: f32x3, bias: f32) -> f32x4"},
    {"texel_fetch", 3, "fn texel_fetch(tex: Sampler3D, coord: i32x3, lod: i32) -> f32x4"},
    {"size", 3, "fn size(tex: Sampler3D, lod: i32) -> u32x3"},
    {"query_levels", 3, "fn query_levels(tex: Sampler3D) -> u32"},
}};

constexpr std::array<BuiltinMember, 7> kSamplerCubeMethods = {{
    {"sample", 3, "fn sample(tex: SamplerCube, dir: f32x3) -> f32x4"},
    {"sample_lod", 3, "fn sample_lod(tex: SamplerCube, dir: f32x3, lod: f32) -> f32x4"},
    {"sample_grad", 3, "fn sample_grad(tex: SamplerCube, dir: f32x3, ddx: f32x3, ddy: f32x3) -> f32x4"},
    {"sample_bias", 3, "fn sample_bias(tex: SamplerCube, dir: f32x3, bias: f32) -> f32x4"},
    {"gather", 3, "fn gather(tex: SamplerCube, dir: f32x3, comp: i32) -> f32x4"},
    {"size", 3, "fn size(tex: SamplerCube, lod: i32) -> u32x2"},
    {"query_levels", 3, "fn query_levels(tex: SamplerCube) -> u32"},
}};

constexpr std::array<BuiltinMember, 5> kSampler2DShadowMethods = {{
    {"sample_compare", 3, "fn sample_compare(tex: Sampler2DShadow, uv: f32x2, dref: f32) -> f32"},
    {"sample_compare_lod", 3, "fn sample_compare_lod(tex: Sampler2DShadow, uv: f32x2, dref: f32, lod: f32) -> f32"},
    {"gather_compare", 3, "fn gather_compare(tex: Sampler2DShadow, uv: f32x2, dref: f32) -> f32x4"},
    {"size", 3, "fn size(tex: Sampler2DShadow, lod: i32) -> u32x2"},
    {"query_levels", 3, "fn query_levels(tex: Sampler2DShadow) -> u32"},
}};

constexpr std::array<BuiltinMember, 3> kStorageImage2DMethods = {{
    {"image_load", 3, "fn image_load(img: StorageImage2D, coord: i32x2) -> f32x4 | u32x4 | i32x4"},
    {"image_store", 3, "fn image_store(img: StorageImage2D, coord: i32x2, value: f32x4 | u32x4 | i32x4)"},
    {"image_size", 3, "fn image_size(img: StorageImage2D) -> u32x2"},
}};

constexpr std::array<BuiltinMember, 1> kUniformMethods = {{
    {"get", 3, "fn get(ubo: Uniform[T]) -> T"},
}};

constexpr std::array<BuiltinMember, 79> kGpuMethods = {{
    {"discard", 3, "fn discard()"},
    {"barrier", 3, "fn barrier()"},
    {"memory_barrier", 3, "fn memory_barrier()"},
    {"non_uniform", 3, "fn non_uniform(idx: u32 | i32) -> u32 | i32"},
    {"atomic_add", 3, "fn atomic_add(inout target: T, value: T) -> T"},
    {"atomic_min", 3, "fn atomic_min(inout target: T, value: T) -> T"},
    {"atomic_max", 3, "fn atomic_max(inout target: T, value: T) -> T"},
    {"atomic_and", 3, "fn atomic_and(inout target: T, value: T) -> T"},
    {"atomic_or", 3, "fn atomic_or(inout target: T, value: T) -> T"},
    {"atomic_xor", 3, "fn atomic_xor(inout target: T, value: T) -> T"},
    {"atomic_exchange", 3, "fn atomic_exchange(inout target: T, value: T) -> T"},
    {"atomic_compare_exchange", 3, "fn atomic_compare_exchange(inout target: T, expected: T, desired: T) -> T"},
    {"atomic_load", 3, "fn atomic_load(target: T) -> T"},
    {"atomic_store", 3, "fn atomic_store(inout target: T, value: T)"},
    {"dpdx", 3, "fn dpdx(x)"},
    {"dpdy", 3, "fn dpdy(x)"},
    {"fwidth", 3, "fn fwidth(x)"},
    {"abs", 3, "fn abs(x)"},
    {"sign", 3, "fn sign(x)"},
    {"floor", 3, "fn floor(x)"},
    {"ceil", 3, "fn ceil(x)"},
    {"round", 3, "fn round(x)"},
    {"trunc", 3, "fn trunc(x)"},
    {"fract", 3, "fn fract(x)"},
    {"sin", 3, "fn sin(x)"},
    {"cos", 3, "fn cos(x)"},
    {"tan", 3, "fn tan(x)"},
    {"asin", 3, "fn asin(x)"},
    {"acos", 3, "fn acos(x)"},
    {"atan", 3, "fn atan(x)"},
    {"atan2", 3, "fn atan2(y, x)"},
    {"radians", 3, "fn radians(x)"},
    {"degrees", 3, "fn degrees(x)"},
    {"pow", 3, "fn pow(x, y)"},
    {"exp", 3, "fn exp(x)"},
    {"exp2", 3, "fn exp2(x)"},
    {"log", 3, "fn log(x)"},
    {"log2", 3, "fn log2(x)"},
    {"sqrt", 3, "fn sqrt(x)"},
    {"inverse_sqrt", 3, "fn inverse_sqrt(x)"},
    {"min", 3, "fn min(a, b)"},
    {"max", 3, "fn max(a, b)"},
    {"clamp", 3, "fn clamp(x, lo, hi)"},
    {"step", 3, "fn step(edge, x)"},
    {"mix", 3, "fn mix(x, y, a)"},
    {"smoothstep", 3, "fn smoothstep(edge0, edge1, x)"},
    {"fma", 3, "fn fma(a, b, c)"},
    {"length", 3, "fn length(x) -> f32"},
    {"distance", 3, "fn distance(a, b) -> f32"},
    {"normalize", 3, "fn normalize(x)"},
    {"dot", 3, "fn dot(a, b) -> f32"},
    {"cross", 3, "fn cross(a: f32x3, b: f32x3) -> f32x3"},
    {"reflect", 3, "fn reflect(i, n)"},
    {"refract", 3, "fn refract(i, n, eta)"},
    {"face_forward", 3, "fn face_forward(n, i, nref)"},
    {"transpose", 3, "fn transpose(m: matN) -> matN"},
    {"determinant", 3, "fn determinant(m: matN) -> f32"},
    {"inverse", 3, "fn inverse(m: matN) -> matN"},
    {"clz", 3, "fn clz(x: i32 | u32 | i32xN | u32xN) -> T"},
    {"ctz", 3, "fn ctz(x: i32 | u32 | i32xN | u32xN) -> T"},
    {"popcnt", 3, "fn popcnt(x: i32 | u32 | i32xN | u32xN) -> T"},
    {"reverse_bits", 3, "fn reverse_bits(x: i32 | u32 | i32xN | u32xN) -> T"},
    {"bitfield_extract", 3, "fn bitfield_extract(val: T, offset: u32 | i32, count: u32 | i32) -> T"},
    {"bitfield_insert", 3, "fn bitfield_insert(base: T, insert: T, offset: u32 | i32, count: u32 | i32) -> T"},
    {"pack_unorm4x8", 3, "fn pack_unorm4x8(v: f32x4) -> u32"},
    {"unpack_unorm4x8", 3, "fn unpack_unorm4x8(p: u32) -> f32x4"},
    {"pack_snorm4x8", 3, "fn pack_snorm4x8(v: f32x4) -> u32"},
    {"unpack_snorm4x8", 3, "fn unpack_snorm4x8(p: u32) -> f32x4"},
    {"pack_unorm2x16", 3, "fn pack_unorm2x16(v: f32x2) -> u32"},
    {"unpack_unorm2x16", 3, "fn unpack_unorm2x16(p: u32) -> f32x2"},
    {"pack_snorm2x16", 3, "fn pack_snorm2x16(v: f32x2) -> u32"},
    {"unpack_snorm2x16", 3, "fn unpack_snorm2x16(p: u32) -> f32x2"},
    {"pack_half2x16", 3, "fn pack_half2x16(v: f32x2) -> u32"},
    {"unpack_half2x16", 3, "fn unpack_half2x16(p: u32) -> f32x2"},
    {"select", 3, "fn select(cond: bool | boolxN, a: T, b: T) -> T"},
    {"any", 3, "fn any(b: boolxN) -> bool"},
    {"all", 3, "fn all(b: boolxN) -> bool"},
    {"isnan", 3, "fn isnan(x: f32 | f32xN) -> bool | boolxN"},
    {"isinf", 3, "fn isinf(x: f32 | f32xN) -> bool | boolxN"},
}};

constexpr std::array<BuiltinMember, 2> kMat2Methods = {{
    {"new", 2, "fn new(c0: f32x2, c1: f32x2) -> mat2"},
    {"diag", 2, "fn diag(s: f32) -> mat2"},
}};

constexpr std::array<BuiltinMember, 2> kMat3Methods = {{
    {"new", 2, "fn new(c0: f32x3, c1: f32x3, c2: f32x3) -> mat3"},
    {"diag", 2, "fn diag(s: f32) -> mat3"},
}};

constexpr std::array<BuiltinMember, 2> kMat4Methods = {{
    {"new", 2, "fn new(c0: f32x4, c1: f32x4, c2: f32x4, c3: f32x4) -> mat4"},
    {"diag", 2, "fn diag(s: f32) -> mat4"},
}};

constexpr std::array<BuiltinMember, 3> kCPtrAllMethods = {{
    {"null", 2, "fn null[T]() -> CPtr[T]"},
    {"null_mut", 2, "fn null_mut[T]() -> CPtr[mut T]"},
    {"is_null", 2, "fn is_null(p: CPtr[T]) -> bool"},
}};

constexpr std::array<BuiltinMember, 6> kCFnAllMethods = {{
    {"null", 2, "fn null[F]() -> CFn[F]"},
    {"is_null", 2, "fn is_null(f: CFn[F]) -> bool"},
    {"addr", 2, "fn addr(f: CFn[F]) -> u64"},
    {"to_ptr", 2, "fn to_ptr(f: CFn[F]) -> CPtr[mut ()]"},
    {"from_ptr", 2, "fn from_ptr[F](p: CPtr[T]) -> CFn[F]"},
    {"from_addr", 2, "fn from_addr[F](addr: u64) -> CFn[F]"},
}};

constexpr std::array<BuiltinMember, 1> kIdMembers = {{
    {"NULL", 21, "Id[Table]"},
}};

constexpr std::array<BuiltinMember, 2> kErrorTraceMethods = {{
    {"len", 2, "fn len(trace: ErrorTrace) -> usize"},
    {"print", 2, "fn print(trace: ErrorTrace)"},
}};

constexpr std::array<BuiltinMember, 11> kSimdNamespaceMethods = {{
    {"min", 3, "fn min(a: Vec, b: Vec) -> Vec"},
    {"max", 3, "fn max(a: Vec, b: Vec) -> Vec"},
    {"abs", 3, "fn abs(a: Vec) -> Vec"},
    {"dot", 3, "fn dot(a: Vec, b: Vec) -> Elem"},
    {"fma", 3, "fn fma(a: Vec, b: Vec, c: Vec) -> Vec"},
    {"sum", 3, "fn sum(a: Vec) -> Elem"},
    {"bitmask", 3, "fn bitmask(mask: Vec) -> u32"},
    {"select", 3, "fn select(mask: Vec, a: Vec, b: Vec) -> Vec"},
    {"splat", 3, "fn splat[T, N](val: T) -> vec[T, N]"},
    {"load", 3, "fn load[T, N](src: view [T], off: usize) -> vec[T, N]"},
    {"store", 3, "fn store(v: Vec, inout dst: view mut [T], off: usize)"},
}};

constexpr std::array<BuiltinMember, 4> kSimdTypeMethods = {{
    {"new", 2, "fn new(...) -> Self"},
    {"splat", 2, "fn splat(v: Elem) -> Self"},
    {"load", 2, "fn load(src: view [Elem], off: usize) -> Self"},
    {"store", 2, "fn store(v: Self, inout dst: view mut [Elem], off: usize)"},
}};

constexpr std::array<BuiltinMember, 2> kIntCastMethods = {{
    {"from", 2, "fn from(x) -> Self"},
    {"trunc", 2, "fn trunc(x) -> Self"},
}};

constexpr std::array<BuiltinMember, 7> kF32Methods = {{
    {"from", 2, "fn from(x) -> f32"},
    {"trunc", 2, "fn trunc(x) -> f32"},
    {"to_i32_sat", 2, "fn to_i32_sat(x: f32) -> i32"},
    {"fma", 2, "fn fma(a: f32, b: f32, c: f32) -> f32"},
    {"min", 2, "fn min(a: f32, b: f32) -> f32"},
    {"max", 2, "fn max(a: f32, b: f32) -> f32"},
    {"sqrt", 2, "fn sqrt(x: f32) -> f32"},
}};

constexpr std::array<BuiltinMember, 7> kF64Methods = {{
    {"from", 2, "fn from(x) -> f64"},
    {"trunc", 2, "fn trunc(x) -> f64"},
    {"to_i64_sat", 2, "fn to_i64_sat(x: f64) -> i64"},
    {"fma", 2, "fn fma(a: f64, b: f64, c: f64) -> f64"},
    {"min", 2, "fn min(a: f64, b: f64) -> f64"},
    {"max", 2, "fn max(a: f64, b: f64) -> f64"},
    {"sqrt", 2, "fn sqrt(x: f64) -> f64"},
}};

constexpr std::array<BuiltinMember, 2> kEndianMethods = {{
    {"from", 2, "fn from(x) -> Self"},
    {"to_native", 2, "fn to_native(x: Self) -> Native"},
}};

bool isBuiltinIntName(std::string_view name)
{
    return name == "i8" || name == "i16" || name == "i32" || name == "i64" || name == "isize" || name == "u8"
        || name == "u16" || name == "u32" || name == "u64" || name == "usize";
}

bool isBuiltinEndianName(std::string_view name)
{
    return name == "u16_le" || name == "u32_le" || name == "u64_le" || name == "u16_be" || name == "u32_be"
        || name == "u64_be" || name == "i16_le" || name == "i32_le" || name == "i64_le" || name == "i16_be"
        || name == "i32_be" || name == "i64_be";
}

bool isBuiltinSimdTypeName(std::string_view name)
{
    return name == "f32x2" || name == "f32x3" || name == "f32x4" || name == "f64x2" || name == "i32x2"
        || name == "i32x3" || name == "i32x4" || name == "u32x2" || name == "u32x3" || name == "u32x4"
        || name == "boolx2" || name == "boolx3" || name == "boolx4" || name == "u8x16" || name == "i8x16"
        || name == "i16x8" || name == "u16x8";
}

uint32_t simdLaneCountForName(std::string_view name, std::string_view& elemOut)
{
    if (name == "f32x2") {
        elemOut = "f32";
        return 2U;
    }
    if (name == "f32x3") {
        elemOut = "f32";
        return 3U;
    }
    if (name == "f32x4") {
        elemOut = "f32";
        return 4U;
    }
    if (name == "f64x2") {
        elemOut = "f64";
        return 2U;
    }
    if (name == "i32x2") {
        elemOut = "i32";
        return 2U;
    }
    if (name == "i32x3") {
        elemOut = "i32";
        return 3U;
    }
    if (name == "i32x4") {
        elemOut = "i32";
        return 4U;
    }
    if (name == "u32x2") {
        elemOut = "u32";
        return 2U;
    }
    if (name == "u32x3") {
        elemOut = "u32";
        return 3U;
    }
    if (name == "u32x4") {
        elemOut = "u32";
        return 4U;
    }
    if (name == "boolx2") {
        elemOut = "bool";
        return 2U;
    }
    if (name == "boolx3") {
        elemOut = "bool";
        return 3U;
    }
    if (name == "boolx4") {
        elemOut = "bool";
        return 4U;
    }
    return 0U;
}

std::span<const BuiltinMember> builtinNamespaceMembers(std::string_view name)
{
    if (name == "Vec") {
        return kVecAllMethods;
    }
    if (name == "Slice") {
        return kSliceAllMethods;
    }
    if (name == "String") {
        return kStringAllMethods;
    }
    if (name == "TempVec") {
        return kTempVecAllMethods;
    }
    if (name == "TempStr") {
        return kTempStrAllMethods;
    }
    if (name == "BumpArena") {
        return kBumpArenaAllMethods;
    }
    if (name == "Option") {
        return kOptionMembers;
    }
    if (name == "Table") {
        return kTableMethods;
    }
    if (name == "fmt") {
        return kFmtMethods;
    }
    if (name == "Sys") {
        return kSysMethods;
    }
    if (name == "io") {
        return kIoMethods;
    }
    if (name == "Atomic") {
        return kAtomicAllMethods;
    }
    if (name == "WeakLock") {
        return kWeakLockMethods;
    }
    if (name == "Scope") {
        return kScopeMethods;
    }
    if (name == "Task") {
        return kTaskMethods;
    }
    if (name == "Thread") {
        return kThreadMethods;
    }
    if (name == "JoinHandle") {
        return kJoinHandleMethods;
    }
    if (name == "ArcBox") {
        return kArcBoxMethods;
    }
    if (name == "WeakBox") {
        return kWeakBoxMethods;
    }
    if (name == "Shader") {
        return kShaderMethods;
    }
    if (name == "Sampler2D") {
        return kSampler2DMethods;
    }
    if (name == "Sampler2DArray") {
        return kSampler2DArrayMethods;
    }
    if (name == "Texture2D") {
        return kTexture2DMethods;
    }
    if (name == "Sampler3D") {
        return kSampler3DMethods;
    }
    if (name == "SamplerCube") {
        return kSamplerCubeMethods;
    }
    if (name == "Sampler2DShadow") {
        return kSampler2DShadowMethods;
    }
    if (name == "StorageImage2D") {
        return kStorageImage2DMethods;
    }
    if (name == "Uniform") {
        return kUniformMethods;
    }
    if (name == "gpu") {
        return kGpuMethods;
    }
    if (name == "mat2") {
        return kMat2Methods;
    }
    if (name == "mat3") {
        return kMat3Methods;
    }
    if (name == "mat4") {
        return kMat4Methods;
    }
    if (name == "CPtr") {
        return kCPtrAllMethods;
    }
    if (name == "CFn") {
        return kCFnAllMethods;
    }
    if (name == "Id") {
        return kIdMembers;
    }
    if (name == "ErrorTrace") {
        return kErrorTraceMethods;
    }
    if (name == "vec") {
        return kSimdNamespaceMethods;
    }
    if (name == "target") {
        return kTargetMembers;
    }
    if (name == "TargetOs") {
        return kTargetOsMembers;
    }
    if (name == "TargetArch") {
        return kTargetArchMembers;
    }
    if (isBuiltinSimdTypeName(name)) {
        return kSimdTypeMethods;
    }
    if (name == "f32") {
        return kF32Methods;
    }
    if (name == "f64") {
        return kF64Methods;
    }
    if (isBuiltinIntName(name)) {
        return kIntCastMethods;
    }
    if (isBuiltinEndianName(name)) {
        return kEndianMethods;
    }
    return {};
}

bool isOffsetInCommentOrString(std::string_view content, uint32_t offset)
{
    const uint32_t clamped = std::min<uint32_t>(offset, static_cast<uint32_t>(content.size()));
    size_t lineStart = 0;
    if (clamped > 0U) {
        const size_t prevNl = content.rfind('\n', clamped - 1U);
        lineStart = (prevNl == std::string_view::npos) ? 0U : (prevNl + 1U);
    }
    bool inString = false;
    bool inByte = false;
    for (size_t i = lineStart; i < clamped; ++i) {
        const char ch = content[i];
        if (inString) {
            if (ch == '\\' && i + 1U < clamped) {
                ++i;
            } else if (ch == '"') {
                inString = false;
            }
            continue;
        }
        if (inByte) {
            if (ch == '\\' && i + 1U < clamped) {
                ++i;
            } else if (ch == '\'') {
                inByte = false;
            }
            continue;
        }
        if (ch == '/' && i + 1U < clamped && content[i + 1U] == '/') {
            return true;
        }
        if (ch == '"') {
            inString = true;
        } else if (ch == '\'') {
            inByte = true;
        }
    }
    return inString || inByte;
}

struct DotSegment
{
    std::string name;
    uint32_t indexCount = 0;
};

struct CompletionCursorContext
{
    uint32_t offset = 0;
    uint32_t prefixStart = 0;
    bool inCommentOrString = false;
    bool hasDotReceiver = false;
    bool hasAtAttr = false;
    std::string prefix;
    std::vector<DotSegment> dotChain;
};

std::optional<size_t> findOpenBracketInWindow(std::string_view content, size_t winStart, size_t closePos)
{
    std::vector<size_t> stack;
    bool inString = false;
    bool inByte = false;
    bool inComment = false;
    for (size_t i = winStart; i <= closePos; ++i) {
        const char ch = content[i];
        if (inComment) {
            if (ch == '\n') {
                inComment = false;
            }
            continue;
        }
        if (inString) {
            if (ch == '\\' && i + 1U <= closePos && content[i + 1U] != '\n' && content[i + 1U] != '\r') {
                ++i;
            } else if (ch == '"' || ch == '\n' || ch == '\r') {
                inString = false;
            }
            continue;
        }
        if (inByte) {
            if (ch == '\\' && i + 1U <= closePos && content[i + 1U] != '\n' && content[i + 1U] != '\r') {
                ++i;
            } else if (ch == '\'' || ch == '\n' || ch == '\r') {
                inByte = false;
            }
            continue;
        }
        if (ch == '/' && i + 1U <= closePos && content[i + 1U] == '/') {
            inComment = true;
            ++i;
            continue;
        }
        if (ch == '"') {
            inString = true;
            continue;
        }
        if (ch == '\'') {
            inByte = true;
            continue;
        }
        if (ch == '[') {
            stack.push_back(i);
        } else if (ch == ']') {
            if (i == closePos) {
                if (!stack.empty()) {
                    return stack.back();
                }
                return std::nullopt;
            }
            if (!stack.empty()) {
                stack.pop_back();
            }
        }
    }
    return std::nullopt;
}

std::optional<size_t> findMatchingOpenBracket(std::string_view content, size_t closePos)
{
    if (closePos >= content.size() || content[closePos] != ']') {
        return std::nullopt;
    }
    size_t lineStart = 0U;
    if (closePos > 0U) {
        const size_t prevNl = content.rfind('\n', closePos - 1U);
        lineStart = (prevNl == std::string_view::npos) ? 0U : (prevNl + 1U);
    }
    if (const auto onLine = findOpenBracketInWindow(content, lineStart, closePos); onLine.has_value()) {
        return onLine;
    }
    if (lineStart == 0U) {
        return std::nullopt;
    }
    size_t winStart = (closePos > 4096U) ? (closePos - 4096U) : 0U;
    if (winStart > 0U) {
        const size_t nextNl = content.find('\n', winStart);
        winStart = (nextNl == std::string_view::npos || nextNl + 1U > lineStart) ? lineStart : (nextNl + 1U);
    }
    if (winStart < lineStart) {
        return findOpenBracketInWindow(content, winStart, closePos);
    }
    return std::nullopt;
}

CompletionCursorContext extractCompletionContext(std::string_view content, uint32_t offset)
{
    CompletionCursorContext ctx;
    const uint32_t clamped = std::min<uint32_t>(offset, static_cast<uint32_t>(content.size()));
    ctx.offset = clamped;
    ctx.inCommentOrString = isOffsetInCommentOrString(content, clamped);
    if (ctx.inCommentOrString) {
        ctx.prefixStart = clamped;
        return ctx;
    }

    uint32_t pStart = clamped;
    while (pStart > 0U && isIdentChar(content[pStart - 1U])) {
        --pStart;
    }
    ctx.prefixStart = pStart;
    ctx.prefix = std::string(content.substr(pStart, clamped - pStart));

    if (pStart >= 1U && content[pStart - 1U] == '@') {
        ctx.hasAtAttr = true;
    }

    // Detect whether a receiver expression immediately precedes a member-access dot.
    if (pStart >= 2U && content[pStart - 1U] == '.' && content[pStart - 2U] != '.') {
        const char prevCh = content[pStart - 2U];
        const bool isPostfixTry = (prevCh == '?') && (pStart < 3U || content[pStart - 3U] != '?');
        if (isIdentChar(prevCh) || prevCh == ']' || prevCh == ')' || prevCh == '}' || prevCh == '"' || prevCh == '\''
            || isPostfixTry) {
            ctx.hasDotReceiver = true;
        }
    }

    // Extract chained dot segments before `pStart`, preserving `[...]` index counts and skipping `.[...]` generic args.
    uint32_t pos = pStart;
    std::vector<DotSegment> reversed;
    bool truncated = false;
    if (ctx.hasDotReceiver) {
        while (pos > 0U && content[pos - 1U] == '.') {
            if (pos >= 2U && content[pos - 2U] == '.') {
                break;
            }
            uint32_t segEnd = pos - 1U;
            if (segEnd == 0U) {
                truncated = true;
                break;
            }
            uint32_t indexCount = 0U;
            while (segEnd > 0U && content[segEnd - 1U] == ']') {
                const auto openIdx = findMatchingOpenBracket(content, static_cast<size_t>(segEnd - 1U));
                if (!openIdx.has_value()) {
                    truncated = true;
                    break;
                }
                const uint32_t openU = static_cast<uint32_t>(*openIdx);
                if (openU > 0U && content[openU - 1U] == '.') {
                    if (openU >= 2U && content[openU - 2U] == '.') {
                        truncated = true;
                        break;
                    }
                    segEnd = openU - 1U;
                } else {
                    ++indexCount;
                    segEnd = openU;
                }
            }
            if (truncated) {
                break;
            }
            uint32_t segStart = segEnd;
            while (segStart > 0U && isIdentChar(content[segStart - 1U])) {
                --segStart;
            }
            if (segStart == segEnd) {
                truncated = true;
                break;
            }
            reversed.push_back(DotSegment{std::string(content.substr(segStart, segEnd - segStart)), indexCount});
            pos = segStart;
            if (reversed.size() >= 16U) {
                if (pos > 0U && content[pos - 1U] == '.' && (pos < 2U || content[pos - 2U] != '.')) {
                    truncated = true;
                }
                break;
            }
        }
    }
    if (truncated) {
        reversed.clear();
    }
    ctx.dotChain.assign(reversed.rbegin(), reversed.rend());
    return ctx;
}

struct LexLocal
{
    std::string name;
    std::string typeText;
    uint32_t nameEndOffset = 0;
    bool isParam = false;
};

struct LexScopeResult
{
    bool inFunction = false;
    std::string enclosingFnName;
    std::string enclosingImplTarget;
    uint32_t enclosingFnStartOffset = 0;
    uint32_t pendingLetStartOffset = std::numeric_limits<uint32_t>::max();
    std::vector<LexLocal> locals;
    std::vector<std::pair<uint32_t, uint32_t>> closedBraceRanges;
};

bool isContinuationOpToken(TokenKind k)
{
    switch (k) {
    case TokenKind::Plus:
    case TokenKind::Minus:
    case TokenKind::Star:
    case TokenKind::Slash:
    case TokenKind::Percent:
    case TokenKind::PlusPercent:
    case TokenKind::MinusPercent:
    case TokenKind::StarPercent:
    case TokenKind::PlusPipe:
    case TokenKind::MinusPipe:
    case TokenKind::Amp:
    case TokenKind::Pipe:
    case TokenKind::PipeGt:
    case TokenKind::Caret:
    case TokenKind::Shl:
    case TokenKind::Shr:
    case TokenKind::EqEq:
    case TokenKind::BangEq:
    case TokenKind::Lt:
    case TokenKind::LtEq:
    case TokenKind::Gt:
    case TokenKind::GtEq:
    case TokenKind::Dot:
    case TokenKind::Question:
    case TokenKind::QuestionQuestion:
    case TokenKind::KwAnd:
    case TokenKind::KwOr:
    case TokenKind::KwAs:
    case TokenKind::KwCatch:
    case TokenKind::RParen:
    case TokenKind::RBracket:
        return true;
    default:
        return false;
    }
}

bool isTrailingContinuationToken(TokenKind k)
{
    switch (k) {
    case TokenKind::Plus:
    case TokenKind::Minus:
    case TokenKind::Star:
    case TokenKind::Slash:
    case TokenKind::Percent:
    case TokenKind::PlusPercent:
    case TokenKind::MinusPercent:
    case TokenKind::StarPercent:
    case TokenKind::PlusPipe:
    case TokenKind::MinusPipe:
    case TokenKind::Amp:
    case TokenKind::Pipe:
    case TokenKind::PipeGt:
    case TokenKind::Caret:
    case TokenKind::Shl:
    case TokenKind::Shr:
    case TokenKind::Bang:
    case TokenKind::Tilde:
    case TokenKind::Eq:
    case TokenKind::EqEq:
    case TokenKind::BangEq:
    case TokenKind::Lt:
    case TokenKind::LtEq:
    case TokenKind::Gt:
    case TokenKind::GtEq:
    case TokenKind::Dot:
    case TokenKind::DotDot:
    case TokenKind::DotDotEq:
    case TokenKind::Comma:
    case TokenKind::QuestionQuestion:
    case TokenKind::KwAnd:
    case TokenKind::KwOr:
    case TokenKind::KwAs:
    case TokenKind::KwMove:
    case TokenKind::KwInout:
    case TokenKind::KwIn:
        return true;
    default:
        return false;
    }
}

bool isTopLevelDeclStarter(TokenKind k)
{
    switch (k) {
    case TokenKind::KwPub:
    case TokenKind::KwFn:
    case TokenKind::KwStruct:
    case TokenKind::KwTable:
    case TokenKind::KwEnum:
    case TokenKind::KwType:
    case TokenKind::KwDistinct:
    case TokenKind::KwCap:
    case TokenKind::KwCapset:
    case TokenKind::KwTrait:
    case TokenKind::KwImpl:
    case TokenKind::KwConst:
    case TokenKind::KwTest:
    case TokenKind::KwImport:
    case TokenKind::KwCImport:
    case TokenKind::KwCppImport:
    case TokenKind::KwOverlay:
    case TokenKind::At:
        return true;
    default:
        return false;
    }
}

std::string normalizeTypeText(std::string_view raw, std::string_view implTarget)
{
    while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) {
        raw.remove_prefix(1);
    }
    while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) {
        raw.remove_suffix(1);
    }
    if (raw == "Self" && !implTarget.empty()) {
        return std::string(implTarget);
    }
    return std::string(raw);
}

std::string inferSimpleInitType(std::string_view content, const TokenPool& toks, const StringPool& strings,
                                uint32_t startIdx, uint32_t endIdx, std::string_view implTarget)
{
    if (startIdx > endIdx || startIdx > toks.count()) {
        return {};
    }
    uint32_t idx = startIdx;
    if (toks.kinds[idx] == TokenKind::KwMove && idx < endIdx) {
        ++idx;
    }
    const TokenKind k0 = toks.kinds[idx];
    if (k0 == TokenKind::StringLit) {
        return "Str";
    }
    if (k0 == TokenKind::KwTrue || k0 == TokenKind::KwFalse) {
        return "bool";
    }
    if (k0 == TokenKind::Ident) {
        std::string head(strings.view(toks.syms[idx]));
        if (head == "Self" && !implTarget.empty()) {
            head = std::string(implTarget);
        }
        uint32_t cur = idx + 1U;
        // Handle `mod.Type` prefix before `.{` or `.method(`.
        std::string qualPath = head;
        if (cur + 1U <= endIdx && toks.kinds[cur] == TokenKind::Dot && toks.kinds[cur + 1U] == TokenKind::Ident) {
            const std::string_view second = strings.view(toks.syms[cur + 1U]);
            // Check for `mod.Type.{` or `mod.Type.method(`.
            if (cur + 2U <= endIdx && toks.kinds[cur + 2U] == TokenKind::Dot) {
                qualPath += ".";
                qualPath += second;
                cur += 2U;
                head = std::string(second);
            }
        }
        // Capture optional `.[T, ...]` generic arguments.
        std::string genArgs;
        if (cur + 1U <= endIdx && toks.kinds[cur] == TokenKind::Dot && toks.kinds[cur + 1U] == TokenKind::LBracket) {
            const uint32_t lbOff = toks.offsets[cur + 1U];
            uint32_t scan = cur + 2U;
            int depth = 1;
            while (scan <= endIdx && depth > 0) {
                if (toks.kinds[scan] == TokenKind::LBracket) {
                    ++depth;
                } else if (toks.kinds[scan] == TokenKind::RBracket) {
                    --depth;
                }
                ++scan;
            }
            if (depth == 0 && scan > cur + 2U) {
                const uint32_t rbEnd = toks.offsets[scan - 1U] + toks.lengths[scan - 1U];
                if (lbOff < rbEnd && rbEnd <= content.size()) {
                    genArgs = std::string(content.substr(lbOff, rbEnd - lbOff));
                }
            }
            cur = scan;
        }
        if (cur + 1U <= endIdx && toks.kinds[cur] == TokenKind::Dot) {
            const TokenKind afterDot = toks.kinds[cur + 1U];
            if (afterDot == TokenKind::LBrace) {
                // Struct literal `Point.{ ... }` or `mod.Point.{ ... }`.
                return qualPath;
            }
            if (afterDot == TokenKind::Ident) {
                const std::string_view meth = strings.view(toks.syms[cur + 1U]);
                if (head == "Vec") {
                    if (meth == "new" || meth == "with_capacity") {
                        return genArgs.empty() ? std::string("Vec") : ("Vec" + genArgs);
                    }
                    if (meth == "as_slice") {
                        return "view [T]";
                    }
                    if (meth == "as_mut_slice") {
                        return "view mut [T]";
                    }
                    if (meth == "len" || meth == "capacity") {
                        return "usize";
                    }
                    if (meth == "is_empty") {
                        return "bool";
                    }
                } else if (head == "String") {
                    if (meth == "new" || meth == "with_capacity" || meth == "from_str" || meth == "fmt") {
                        return "String";
                    }
                    if (meth == "as_str") {
                        return "Str";
                    }
                    if (meth == "as_bytes") {
                        return "view [u8]";
                    }
                    if (meth == "len") {
                        return "usize";
                    }
                    if (meth == "is_empty") {
                        return "bool";
                    }
                } else if (head == "TempVec") {
                    if (meth == "new" || meth == "with_capacity") {
                        return genArgs.empty() ? std::string("TempVec") : ("TempVec" + genArgs);
                    }
                    if (meth == "as_slice") {
                        return "view [T]";
                    }
                    if (meth == "as_mut_slice") {
                        return "view mut [T]";
                    }
                    if (meth == "len") {
                        return "usize";
                    }
                } else if (head == "TempStr") {
                    if (meth == "new" || meth == "from_str" || meth == "fmt") {
                        return "TempStr";
                    }
                    if (meth == "as_str") {
                        return "Str";
                    }
                    if (meth == "len") {
                        return "usize";
                    }
                } else if (head == "BumpArena" && meth == "new") {
                    return "BumpArena";
                } else if (head == "Slice") {
                    if (meth == "as_view" || meth == "sub") {
                        return "view [T]";
                    }
                    if (meth == "as_mut") {
                        return "view mut [T]";
                    }
                    if (meth == "len" || meth == "copy") {
                        return "usize";
                    }
                } else if (head == "Option" && (meth == "Some" || meth == "None")) {
                    return "Option";
                } else if (head == "Atomic" && meth == "new") {
                    return "Atomic";
                } else if (head == "WeakLock" && meth == "new") {
                    return "WeakLock";
                } else if (!head.empty() && head[0] >= 'A' && head[0] <= 'Z'
                           && (meth == "new" || meth == "with_capacity" || meth == "default" || meth == "zero")) {
                    return qualPath;
                }
            }
        }
    }
    return {};
}

// Scans tokens up to `cursorOffset` to track open scopes, local bindings, and inferred types.
LexScopeResult scanLexicalScope(std::string_view content, uint32_t cursorOffset, uint32_t prefixStart)
{
    LexScopeResult res;
    const uint32_t clampedCursor = std::min<uint32_t>(cursorOffset, static_cast<uint32_t>(content.size()));
    if (clampedCursor == 0U) {
        return res;
    }

    SourceManager scratchSources;
    StringPool scratchStrings;
    DiagSink scratchDiags;
    const FileId fid = scratchSources.addFile("<lsp-scan>", std::string(content.substr(0, clampedCursor)));
    const TokenPool toks = lexFile(fid, scratchSources, scratchStrings, scratchDiags);
    const uint32_t n = toks.count();

    struct ScopeFrame
    {
        uint32_t openBraceOffset = 0;
        uint32_t scopeStartOffset = 0;
        uint32_t fnStartOffset = 0;
        bool isFnOrTestBody = false;
        bool isImplBlock = false;
        std::string fnName;
        std::string implTargetType;
        std::vector<LexLocal> locals;
    };

    struct PendingLet
    {
        std::vector<LexLocal> locals;
        size_t braceDepth = 0;
        int parenDepth = 0;
        int bracketDepth = 0;
        bool sawEq = false;
        uint32_t startOffset = 0;
        uint32_t eqEndOffset = 0;
        uint32_t initStartTok = 0;
        uint32_t lastInitTokEnd = 0;
        TokenKind lastInitTokKind = TokenKind::Invalid;
    };

    std::vector<ScopeFrame> stack;
    std::vector<LexLocal> pendingBlockLocals;
    uint32_t pendingBlockHeaderOffset = 0;
    bool pendingIsFn = false;
    std::string pendingFnName;
    uint32_t pendingFnStartOffset = 0;
    bool pendingIsImpl = false;
    std::string pendingImplTarget;
    std::optional<PendingLet> pendingLet;

    int parenDepth = 0;
    int bracketDepth = 0;

    auto currentImplTarget = [&]() -> std::string_view {
        for (size_t si = stack.size(); si > 0U; --si) {
            if (stack[si - 1U].isImplBlock) {
                return stack[si - 1U].implTargetType;
            }
        }
        return {};
    };

    auto insideFnBody = [&]() -> bool {
        for (size_t si = stack.size(); si > 0U; --si) {
            if (stack[si - 1U].isFnOrTestBody) {
                return true;
            }
        }
        return false;
    };

    auto commitPendingLet = [&](uint32_t endTokIdx) {
        if (!pendingLet.has_value()) {
            return;
        }
        if (pendingLet->sawEq && !stack.empty()) {
            if (pendingLet->locals.size() == 1U && pendingLet->locals[0].typeText.empty()
                && pendingLet->initStartTok > 0U && endTokIdx >= pendingLet->initStartTok) {
                pendingLet->locals[0].typeText = inferSimpleInitType(
                    content, toks, scratchStrings, pendingLet->initStartTok, endTokIdx, currentImplTarget());
            }
            for (auto& loc : pendingLet->locals) {
                if (loc.nameEndOffset < prefixStart) {
                    stack.back().locals.push_back(std::move(loc));
                }
            }
        }
        pendingLet.reset();
    };

    auto sliceText = [&](uint32_t startOff, uint32_t endOff) -> std::string_view {
        if (startOff >= endOff || endOff > clampedCursor) {
            return {};
        }
        return content.substr(startOff, endOff - startOff);
    };

    uint32_t i = 1U;
    while (i <= n) {
        const TokenKind k = toks.kinds[i];
        if (k == TokenKind::Eof) {
            break;
        }

        // Check whether a pending `let` or `var` statement ended before this token.
        if (pendingLet.has_value() && pendingLet->sawEq && stack.size() == pendingLet->braceDepth
            && parenDepth == pendingLet->parenDepth && bracketDepth == pendingLet->bracketDepth) {
            if (k == TokenKind::Semi) {
                commitPendingLet(i > 1U ? i - 1U : 0U);
            } else if (toks.precededByNewline(i) && pendingLet->lastInitTokEnd > pendingLet->eqEndOffset
                       && !isTrailingContinuationToken(pendingLet->lastInitTokKind) && !isContinuationOpToken(k)) {
                commitPendingLet(i > 1U ? i - 1U : 0U);
            } else {
                pendingLet->lastInitTokEnd = toks.offsets[i] + toks.lengths[i];
                pendingLet->lastInitTokKind = k;
            }
        } else if (pendingLet.has_value() && pendingLet->sawEq) {
            pendingLet->lastInitTokEnd = toks.offsets[i] + toks.lengths[i];
            pendingLet->lastInitTokKind = k;
        }

        // Track non-brace delimiters.
        if (k == TokenKind::LParen) {
            ++parenDepth;
            ++i;
            continue;
        }
        if (k == TokenKind::RParen) {
            if (parenDepth > 0) {
                --parenDepth;
            }
            ++i;
            continue;
        }
        if (k == TokenKind::LBracket) {
            ++bracketDepth;
            ++i;
            continue;
        }
        if (k == TokenKind::RBracket) {
            if (bracketDepth > 0) {
                --bracketDepth;
            }
            ++i;
            continue;
        }

        if (k == TokenKind::LBrace) {
            const bool isStructLitBrace = (i > 1U && toks.kinds[i - 1U] == TokenKind::Dot);
            ScopeFrame frame;
            frame.openBraceOffset = toks.offsets[i];
            frame.scopeStartOffset = toks.offsets[i];
            if (!isStructLitBrace) {
                if (pendingIsImpl && stack.empty()) {
                    frame.isImplBlock = true;
                    frame.implTargetType = std::move(pendingImplTarget);
                    pendingIsImpl = false;
                    pendingImplTarget.clear();
                } else if (pendingIsFn) {
                    frame.isFnOrTestBody = true;
                    frame.fnStartOffset = pendingFnStartOffset;
                    frame.scopeStartOffset = pendingFnStartOffset;
                    frame.fnName = std::move(pendingFnName);
                    frame.implTargetType = std::string(currentImplTarget());
                    frame.locals = std::move(pendingBlockLocals);
                    pendingIsFn = false;
                    pendingFnName.clear();
                    pendingBlockLocals.clear();
                } else if (!pendingBlockLocals.empty()) {
                    frame.scopeStartOffset = pendingBlockHeaderOffset;
                    frame.locals = std::move(pendingBlockLocals);
                    pendingBlockLocals.clear();
                }
            }
            stack.push_back(std::move(frame));
            ++i;
            continue;
        }

        if (k == TokenKind::RBrace) {
            if (pendingLet.has_value() && stack.size() == pendingLet->braceDepth) {
                pendingLet.reset();
            }
            pendingIsFn = false;
            pendingFnName.clear();
            pendingBlockLocals.clear();
            pendingIsImpl = false;
            pendingImplTarget.clear();
            if (!stack.empty()) {
                const uint32_t scopeStart = stack.back().scopeStartOffset;
                const bool poppedFn = stack.back().isFnOrTestBody;
                const uint32_t closeEnd = toks.offsets[i] + toks.lengths[i];
                res.closedBraceRanges.emplace_back(scopeStart, closeEnd);
                stack.pop_back();
                if (poppedFn) {
                    parenDepth = 0;
                    bracketDepth = 0;
                }
            }
            ++i;
            continue;
        }

        if (k == TokenKind::Semi) {
            if (pendingIsFn && parenDepth == 0 && bracketDepth == 0) {
                pendingIsFn = false;
                pendingFnName.clear();
                pendingBlockLocals.clear();
            }
            ++i;
            continue;
        }

        // Top-level `impl[T] [Trait for] TargetType {`
        if (k == TokenKind::KwImpl && stack.empty() && parenDepth == 0 && bracketDepth == 0) {
            pendingIsFn = false;
            pendingFnName.clear();
            pendingBlockLocals.clear();
            uint32_t cur = i + 1U;
            // Skip optional `[GenParams]`.
            if (cur <= n && toks.kinds[cur] == TokenKind::LBracket) {
                int bd = 1;
                ++cur;
                while (cur <= n && bd > 0) {
                    if (toks.kinds[cur] == TokenKind::LBracket) {
                        ++bd;
                    } else if (toks.kinds[cur] == TokenKind::RBracket) {
                        --bd;
                    }
                    ++cur;
                }
            }
            auto readTypePathName = [&]() -> std::string {
                std::string path;
                if (cur <= n && toks.kinds[cur] == TokenKind::Ident) {
                    path = std::string(scratchStrings.view(toks.syms[cur]));
                    ++cur;
                    while (cur + 1U <= n && toks.kinds[cur] == TokenKind::Dot
                           && toks.kinds[cur + 1U] == TokenKind::Ident) {
                        path.push_back('.');
                        path += scratchStrings.view(toks.syms[cur + 1U]);
                        cur += 2U;
                    }
                }
                if (cur <= n && toks.kinds[cur] == TokenKind::LBracket) {
                    int bd = 1;
                    ++cur;
                    while (cur <= n && bd > 0) {
                        if (toks.kinds[cur] == TokenKind::LBracket) {
                            ++bd;
                        } else if (toks.kinds[cur] == TokenKind::RBracket) {
                            --bd;
                        }
                        ++cur;
                    }
                }
                return path;
            };
            std::string firstTy = readTypePathName();
            if (cur <= n && toks.kinds[cur] == TokenKind::KwFor) {
                ++cur;
                pendingImplTarget = readTypePathName();
            } else {
                pendingImplTarget = std::move(firstTy);
            }
            pendingIsImpl = !pendingImplTarget.empty();
            i = cur;
            continue;
        }

        // Function declaration: `fn name[...](params...) ... {`
        if (k == TokenKind::KwFn && parenDepth == 0 && bracketDepth == 0 && i + 1U <= n
            && toks.kinds[i + 1U] == TokenKind::Ident) {
            pendingIsFn = true;
            pendingFnStartOffset = toks.offsets[i];
            pendingFnName = std::string(scratchStrings.view(toks.syms[i + 1U]));
            pendingBlockLocals.clear();
            uint32_t cur = i + 2U;
            // Skip optional generic parameters `[...]`.
            if (cur <= n && toks.kinds[cur] == TokenKind::LBracket) {
                int bd = 1;
                ++cur;
                while (cur <= n && bd > 0) {
                    if (toks.kinds[cur] == TokenKind::LBracket) {
                        ++bd;
                    } else if (toks.kinds[cur] == TokenKind::RBracket) {
                        --bd;
                    }
                    ++cur;
                }
            }
            // Parse parameter list `(...)`.
            if (cur <= n && toks.kinds[cur] == TokenKind::LParen) {
                ++cur;
                const std::string_view implTgt = currentImplTarget();
                while (cur <= n && toks.kinds[cur] != TokenKind::RParen && toks.kinds[cur] != TokenKind::Eof) {
                    // Skip leading parameter attributes and mode keywords (`in`, `inout`, `move`, `mut`).
                    while (cur <= n) {
                        const TokenKind pk = toks.kinds[cur];
                        if (pk == TokenKind::KwIn || pk == TokenKind::KwInout || pk == TokenKind::KwMove
                            || pk == TokenKind::KwMut) {
                            ++cur;
                        } else if (pk == TokenKind::At) {
                            ++cur;
                            if (cur <= n && toks.kinds[cur] == TokenKind::Ident) {
                                ++cur;
                            }
                            if (cur <= n && toks.kinds[cur] == TokenKind::LParen) {
                                int ad = 1;
                                ++cur;
                                while (cur <= n && ad > 0) {
                                    if (toks.kinds[cur] == TokenKind::LParen) {
                                        ++ad;
                                    } else if (toks.kinds[cur] == TokenKind::RParen) {
                                        --ad;
                                    }
                                    ++cur;
                                }
                            }
                        } else {
                            break;
                        }
                    }
                    if (cur <= n && toks.kinds[cur] == TokenKind::Ident) {
                        LexLocal param;
                        param.name = std::string(scratchStrings.view(toks.syms[cur]));
                        param.nameEndOffset = toks.offsets[cur] + toks.lengths[cur];
                        param.isParam = true;
                        ++cur;
                        if (cur <= n && toks.kinds[cur] == TokenKind::Colon) {
                            ++cur;
                            const uint32_t tyStartOff = (cur <= n) ? toks.offsets[cur] : clampedCursor;
                            uint32_t tyEndOff = tyStartOff;
                            int tdParen = 0;
                            int tdBracket = 0;
                            while (cur <= n) {
                                const TokenKind tk = toks.kinds[cur];
                                if (tk == TokenKind::Eof) {
                                    break;
                                }
                                if (tdParen == 0 && tdBracket == 0
                                    && (tk == TokenKind::Comma || tk == TokenKind::RParen)) {
                                    break;
                                }
                                if (tk == TokenKind::LParen) {
                                    ++tdParen;
                                } else if (tk == TokenKind::RParen && tdParen > 0) {
                                    --tdParen;
                                } else if (tk == TokenKind::LBracket) {
                                    ++tdBracket;
                                } else if (tk == TokenKind::RBracket && tdBracket > 0) {
                                    --tdBracket;
                                }
                                tyEndOff = toks.offsets[cur] + toks.lengths[cur];
                                ++cur;
                            }
                            param.typeText = normalizeTypeText(sliceText(tyStartOff, tyEndOff), implTgt);
                        }
                        if (param.nameEndOffset < prefixStart) {
                            pendingBlockLocals.push_back(std::move(param));
                        }
                    }
                    // Advance to next `,` or `)` at depth 0.
                    int skipP = 0;
                    int skipB = 0;
                    while (cur <= n) {
                        const TokenKind tk = toks.kinds[cur];
                        if (tk == TokenKind::Eof) {
                            break;
                        }
                        if (skipP == 0 && skipB == 0 && (tk == TokenKind::Comma || tk == TokenKind::RParen)) {
                            break;
                        }
                        if (tk == TokenKind::LParen) {
                            ++skipP;
                        } else if (tk == TokenKind::RParen && skipP > 0) {
                            --skipP;
                        } else if (tk == TokenKind::LBracket) {
                            ++skipB;
                        } else if (tk == TokenKind::RBracket && skipB > 0) {
                            --skipB;
                        }
                        ++cur;
                    }
                    if (cur <= n && toks.kinds[cur] == TokenKind::Comma) {
                        ++cur;
                    }
                }
                if (cur <= n && toks.kinds[cur] == TokenKind::RParen) {
                    ++cur;
                }
            }
            i = cur;
            continue;
        }

        // Clear pending function state when a bodyless declaration precedes another top-level item.
        if (pendingIsFn && parenDepth == 0 && bracketDepth == 0 && isTopLevelDeclStarter(k) && k != TokenKind::KwNeeds
            && k != TokenKind::KwFails) {
            pendingIsFn = false;
            pendingFnName.clear();
            pendingBlockLocals.clear();
        }

        // Handle `test "name" {` headers.
        if (k == TokenKind::KwTest && stack.empty() && parenDepth == 0 && bracketDepth == 0) {
            pendingIsFn = true;
            pendingFnStartOffset = toks.offsets[i];
            pendingFnName = "test";
            pendingBlockLocals.clear();
            if (i + 1U <= n && toks.kinds[i + 1U] == TokenKind::StringLit) {
                std::string unq;
                if (unquoteStringLit(scratchStrings.view(toks.syms[i + 1U]), unq)) {
                    pendingFnName = "test \"" + unq + "\"";
                }
                i += 2U;
                continue;
            }
            ++i;
            continue;
        }

        // Extract `let`, `var`, `for`, `catch`, `scope`, and `upgrade` bindings inside bodies.
        if (insideFnBody() && parenDepth == 0 && bracketDepth == 0) {
            if (k == TokenKind::KwLet || k == TokenKind::KwVar) {
                // Commit any previous pending `let` that was clearly terminated.
                if (pendingLet.has_value()) {
                    commitPendingLet(i > 1U ? i - 1U : 0U);
                }
                PendingLet pl;
                pl.startOffset = toks.offsets[i];
                pl.braceDepth = stack.size();
                pl.parenDepth = parenDepth;
                pl.bracketDepth = bracketDepth;
                uint32_t cur = i + 1U;
                const std::string_view implTgt = currentImplTarget();
                if (cur <= n && toks.kinds[cur] == TokenKind::Ident) {
                    LexLocal loc;
                    loc.name = std::string(scratchStrings.view(toks.syms[cur]));
                    loc.nameEndOffset = toks.offsets[cur] + toks.lengths[cur];
                    ++cur;
                    if (cur <= n && toks.kinds[cur] == TokenKind::Colon) {
                        ++cur;
                        const uint32_t tyStartOff = (cur <= n) ? toks.offsets[cur] : clampedCursor;
                        uint32_t tyEndOff = tyStartOff;
                        int tdParen = 0;
                        int tdBracket = 0;
                        while (cur <= n) {
                            const TokenKind tk = toks.kinds[cur];
                            if (tk == TokenKind::Eof) {
                                break;
                            }
                            if (tdParen == 0 && tdBracket == 0
                                && (tk == TokenKind::Eq || tk == TokenKind::Semi
                                    || (toks.precededByNewline(cur) && tyEndOff > tyStartOff))) {
                                break;
                            }
                            if (tk == TokenKind::LParen) {
                                ++tdParen;
                            } else if (tk == TokenKind::RParen && tdParen > 0) {
                                --tdParen;
                            } else if (tk == TokenKind::LBracket) {
                                ++tdBracket;
                            } else if (tk == TokenKind::RBracket && tdBracket > 0) {
                                --tdBracket;
                            }
                            tyEndOff = toks.offsets[cur] + toks.lengths[cur];
                            ++cur;
                        }
                        loc.typeText = normalizeTypeText(sliceText(tyStartOff, tyEndOff), implTgt);
                    }
                    pl.locals.push_back(std::move(loc));
                } else if (cur <= n && toks.kinds[cur] == TokenKind::LParen) {
                    ++cur;
                    int td = 1;
                    while (cur <= n && td > 0) {
                        if (toks.kinds[cur] == TokenKind::LParen) {
                            ++td;
                        } else if (toks.kinds[cur] == TokenKind::RParen) {
                            --td;
                        } else if (td == 1 && toks.kinds[cur] == TokenKind::Ident) {
                            LexLocal loc;
                            loc.name = std::string(scratchStrings.view(toks.syms[cur]));
                            loc.nameEndOffset = toks.offsets[cur] + toks.lengths[cur];
                            pl.locals.push_back(std::move(loc));
                        }
                        ++cur;
                    }
                }
                if (cur <= n && toks.kinds[cur] == TokenKind::Eq) {
                    pl.sawEq = true;
                    pl.eqEndOffset = toks.offsets[cur] + toks.lengths[cur];
                    pl.lastInitTokEnd = pl.eqEndOffset;
                    ++cur;
                    if (cur <= n) {
                        pl.initStartTok = cur;
                    }
                }
                if (!pl.locals.empty()) {
                    pendingLet = std::move(pl);
                }
                i = cur;
                continue;
            }

            if (k == TokenKind::KwFor
                || (k == TokenKind::KwIndependent && i + 1U <= n && toks.kinds[i + 1U] == TokenKind::KwFor)) {
                pendingBlockHeaderOffset = toks.offsets[i];
                uint32_t cur = (k == TokenKind::KwIndependent) ? (i + 2U) : (i + 1U);
                if (cur <= n && toks.kinds[cur] == TokenKind::KwInout) {
                    ++cur;
                }
                pendingBlockLocals.clear();
                if (cur <= n && toks.kinds[cur] == TokenKind::Ident) {
                    LexLocal lv;
                    lv.name = std::string(scratchStrings.view(toks.syms[cur]));
                    lv.nameEndOffset = toks.offsets[cur] + toks.lengths[cur];
                    if (lv.nameEndOffset < prefixStart) {
                        pendingBlockLocals.push_back(std::move(lv));
                    }
                    ++cur;
                } else if (cur <= n && toks.kinds[cur] == TokenKind::LParen) {
                    ++cur;
                    int td = 1;
                    while (cur <= n && td > 0) {
                        if (toks.kinds[cur] == TokenKind::LParen) {
                            ++td;
                        } else if (toks.kinds[cur] == TokenKind::RParen) {
                            --td;
                        } else if (td == 1 && toks.kinds[cur] == TokenKind::Ident) {
                            LexLocal lv;
                            lv.name = std::string(scratchStrings.view(toks.syms[cur]));
                            lv.nameEndOffset = toks.offsets[cur] + toks.lengths[cur];
                            if (lv.nameEndOffset < prefixStart) {
                                pendingBlockLocals.push_back(std::move(lv));
                            }
                        }
                        ++cur;
                    }
                }
                i = cur;
                continue;
            }

            if (k == TokenKind::KwScope) {
                pendingBlockHeaderOffset = toks.offsets[i];
                uint32_t cur = i + 1U;
                pendingBlockLocals.clear();
                if (cur <= n && toks.kinds[cur] == TokenKind::Pipe) {
                    ++cur;
                }
                if (cur <= n && toks.kinds[cur] == TokenKind::Ident) {
                    LexLocal lv;
                    lv.name = std::string(scratchStrings.view(toks.syms[cur]));
                    lv.typeText = "ScopeHandle";
                    lv.nameEndOffset = toks.offsets[cur] + toks.lengths[cur];
                    if (lv.nameEndOffset < prefixStart) {
                        pendingBlockLocals.push_back(std::move(lv));
                    }
                    ++cur;
                    if (cur <= n && toks.kinds[cur] == TokenKind::Pipe) {
                        ++cur;
                    }
                }
                i = cur;
                continue;
            }

            if (k == TokenKind::Ident && scratchStrings.view(toks.syms[i]) == "upgrade" && i + 1U <= n
                && toks.kinds[i + 1U] == TokenKind::Pipe) {
                pendingBlockHeaderOffset = toks.offsets[i];
                uint32_t cur = i + 1U;
                pendingBlockLocals.clear();
                if (cur <= n && toks.kinds[cur] == TokenKind::Pipe) {
                    ++cur;
                    if (cur <= n && toks.kinds[cur] == TokenKind::KwInout) {
                        ++cur;
                    }
                    if (cur <= n && toks.kinds[cur] == TokenKind::Ident) {
                        LexLocal lv;
                        lv.name = std::string(scratchStrings.view(toks.syms[cur]));
                        lv.nameEndOffset = toks.offsets[cur] + toks.lengths[cur];
                        if (lv.nameEndOffset < prefixStart) {
                            pendingBlockLocals.push_back(std::move(lv));
                        }
                        ++cur;
                    }
                    if (cur <= n && toks.kinds[cur] == TokenKind::Pipe) {
                        ++cur;
                    }
                }
                i = cur;
                continue;
            }
        }

        // Parse `catch |err [, trace]| {` bindings in any expression position.
        if (k == TokenKind::KwCatch && insideFnBody()) {
            uint32_t cur = i + 1U;
            if (cur <= n && toks.kinds[cur] == TokenKind::Pipe) {
                pendingBlockHeaderOffset = (pendingLet.has_value() && pendingLet->sawEq && pendingLet->initStartTok > 0U
                                            && pendingLet->initStartTok <= n)
                    ? toks.offsets[pendingLet->initStartTok]
                    : toks.offsets[i];
                pendingBlockLocals.clear();
                ++cur;
                if (cur <= n && (toks.kinds[cur] == TokenKind::Ident || toks.kinds[cur] == TokenKind::Underscore)) {
                    if (toks.kinds[cur] == TokenKind::Ident) {
                        LexLocal lv;
                        lv.name = std::string(scratchStrings.view(toks.syms[cur]));
                        lv.nameEndOffset = toks.offsets[cur] + toks.lengths[cur];
                        if (lv.nameEndOffset < prefixStart) {
                            pendingBlockLocals.push_back(std::move(lv));
                        }
                    }
                    ++cur;
                }
                if (cur <= n && toks.kinds[cur] == TokenKind::Comma) {
                    ++cur;
                    if (cur <= n && (toks.kinds[cur] == TokenKind::Ident || toks.kinds[cur] == TokenKind::Underscore)) {
                        if (toks.kinds[cur] == TokenKind::Ident) {
                            LexLocal lv;
                            lv.name = std::string(scratchStrings.view(toks.syms[cur]));
                            lv.typeText = "ErrorTrace";
                            lv.nameEndOffset = toks.offsets[cur] + toks.lengths[cur];
                            if (lv.nameEndOffset < prefixStart) {
                                pendingBlockLocals.push_back(std::move(lv));
                            }
                        }
                        ++cur;
                    }
                }
                if (cur <= n && toks.kinds[cur] == TokenKind::Pipe) {
                    ++cur;
                }
                i = cur;
                continue;
            }
        }

        // Parse lambda parameters `|a, b: Type| [-> Ret] {` inside an expression.
        if (k == TokenKind::Pipe && insideFnBody()) {
            uint32_t scan = i + 1U;
            std::vector<LexLocal> lamParams;
            const std::string_view implTgt = currentImplTarget();
            bool validLam = true;
            while (scan <= n && toks.kinds[scan] != TokenKind::Pipe) {
                if (toks.kinds[scan] == TokenKind::KwIn || toks.kinds[scan] == TokenKind::KwInout
                    || toks.kinds[scan] == TokenKind::KwMove) {
                    ++scan;
                    continue;
                }
                if (toks.kinds[scan] == TokenKind::Ident) {
                    LexLocal lp;
                    lp.name = std::string(scratchStrings.view(toks.syms[scan]));
                    lp.nameEndOffset = toks.offsets[scan] + toks.lengths[scan];
                    lp.isParam = true;
                    ++scan;
                    if (scan <= n && toks.kinds[scan] == TokenKind::Colon) {
                        ++scan;
                        const uint32_t tyStartOff = (scan <= n) ? toks.offsets[scan] : clampedCursor;
                        uint32_t tyEndOff = tyStartOff;
                        int tdP = 0;
                        int tdB = 0;
                        while (scan <= n) {
                            const TokenKind tk = toks.kinds[scan];
                            if (tdP == 0 && tdB == 0 && (tk == TokenKind::Comma || tk == TokenKind::Pipe)) {
                                break;
                            }
                            if (tk == TokenKind::LParen) {
                                ++tdP;
                            } else if (tk == TokenKind::RParen && tdP > 0) {
                                --tdP;
                            } else if (tk == TokenKind::LBracket) {
                                ++tdB;
                            } else if (tk == TokenKind::RBracket && tdB > 0) {
                                --tdB;
                            } else if (tk == TokenKind::LBrace || tk == TokenKind::RBrace || tk == TokenKind::Semi
                                       || tk == TokenKind::Eof) {
                                validLam = false;
                                break;
                            }
                            tyEndOff = toks.offsets[scan] + toks.lengths[scan];
                            ++scan;
                        }
                        lp.typeText = normalizeTypeText(sliceText(tyStartOff, tyEndOff), implTgt);
                    }
                    if (lp.nameEndOffset < prefixStart) {
                        lamParams.push_back(std::move(lp));
                    }
                    if (scan <= n && toks.kinds[scan] == TokenKind::Comma) {
                        ++scan;
                        continue;
                    }
                    if (scan <= n && toks.kinds[scan] == TokenKind::Pipe) {
                        break;
                    }
                }
                validLam = false;
                break;
            }
            if (validLam && scan <= n && toks.kinds[scan] == TokenKind::Pipe && !lamParams.empty()) {
                uint32_t afterPipe = scan + 1U;
                // Skip optional `-> ReturnType` clause before the opening `{`.
                if (afterPipe <= n && toks.kinds[afterPipe] == TokenKind::Arrow) {
                    ++afterPipe;
                    int retP = 0;
                    int retB = 0;
                    while (afterPipe <= n) {
                        const TokenKind tk = toks.kinds[afterPipe];
                        if (retP == 0 && retB == 0
                            && (tk == TokenKind::LBrace || tk == TokenKind::RBrace || tk == TokenKind::Semi
                                || tk == TokenKind::Eof)) {
                            break;
                        }
                        if (tk == TokenKind::LParen) {
                            ++retP;
                        } else if (tk == TokenKind::RParen && retP > 0) {
                            --retP;
                        } else if (tk == TokenKind::LBracket) {
                            ++retB;
                        } else if (tk == TokenKind::RBracket && retB > 0) {
                            --retB;
                        }
                        ++afterPipe;
                    }
                }
                if (afterPipe <= n && toks.kinds[afterPipe] == TokenKind::LBrace) {
                    pendingBlockHeaderOffset = toks.offsets[i];
                    pendingBlockLocals = std::move(lamParams);
                }
                i = afterPipe;
                continue;
            }
        }

        ++i;
    }

    // Commit a completed `let` or `var` when a newline or semicolon separates it from the cursor.
    if (pendingLet.has_value() && pendingLet->sawEq && stack.size() == pendingLet->braceDepth
        && parenDepth == pendingLet->parenDepth && bracketDepth == pendingLet->bracketDepth
        && pendingLet->lastInitTokEnd > pendingLet->eqEndOffset && pendingLet->lastInitTokEnd <= clampedCursor
        && !isTrailingContinuationToken(pendingLet->lastInitTokKind)) {
        const std::string_view tail =
            content.substr(pendingLet->lastInitTokEnd, clampedCursor - pendingLet->lastInitTokEnd);
        if (tail.find('\n') != std::string_view::npos || tail.find(';') != std::string_view::npos) {
            commitPendingLet(n);
        }
    }
    if (pendingLet.has_value()) {
        res.pendingLetStartOffset = pendingLet->startOffset;
    }

    // Find the innermost enclosing function/test frame on the open scope stack.
    size_t fnFrameIdx = stack.size();
    for (size_t si = stack.size(); si > 0U; --si) {
        if (stack[si - 1U].isFnOrTestBody) {
            fnFrameIdx = si - 1U;
            break;
        }
    }
    if (fnFrameIdx < stack.size()) {
        res.inFunction = true;
        res.enclosingFnName = stack[fnFrameIdx].fnName;
        res.enclosingImplTarget = stack[fnFrameIdx].implTargetType;
        res.enclosingFnStartOffset = stack[fnFrameIdx].fnStartOffset;
        // Collect locals from outermost (fn frame) to innermost, preserving inner shadowing order.
        std::unordered_map<std::string, size_t> byName;
        for (size_t si = fnFrameIdx; si < stack.size(); ++si) {
            for (const auto& loc : stack[si].locals) {
                if (const auto it = byName.find(loc.name); it != byName.end()) {
                    res.locals[it->second] = loc;
                } else {
                    byName.emplace(loc.name, res.locals.size());
                    res.locals.push_back(loc);
                }
            }
        }
    }
    return res;
}

bool isOffsetInClosedBraceRange(uint32_t off, const std::vector<std::pair<uint32_t, uint32_t>>& closedRanges)
{
    for (const auto& [lo, hi] : closedRanges) {
        if (off >= lo && off < hi) {
            return true;
        }
    }
    return false;
}

std::string_view stripGenericSuffix(std::string_view ty)
{
    while (!ty.empty() && (ty.front() == ' ' || ty.front() == '\t')) {
        ty.remove_prefix(1);
    }
    while (!ty.empty() && (ty.back() == ' ' || ty.back() == '\t')) {
        ty.remove_suffix(1);
    }
    const size_t br = ty.find('[');
    if (br != std::string_view::npos) {
        ty = ty.substr(0, br);
    }
    while (!ty.empty() && (ty.back() == ' ' || ty.back() == '\t')) {
        ty.remove_suffix(1);
    }
    return ty;
}

bool typeNamesMatch(std::string_view implTarget, std::string_view queryType)
{
    if (implTarget.empty() || queryType.empty()) {
        return false;
    }
    if (implTarget == queryType) {
        return true;
    }
    const bool implIsStr = (implTarget == "Str" || implTarget == "str");
    const bool queryIsStr = (queryType == "Str" || queryType == "str");
    if (implIsStr && queryIsStr) {
        return true;
    }
    // Strip optional module alias prefix (`mod.Type` vs `Type`) when comparing.
    const size_t implDot = implTarget.rfind('.');
    const std::string_view implTail =
        (implDot == std::string_view::npos) ? implTarget : implTarget.substr(implDot + 1U);
    const size_t queryDot = queryType.rfind('.');
    const std::string_view queryTail =
        (queryDot == std::string_view::npos) ? queryType : queryType.substr(queryDot + 1U);
    if (queryDot == std::string_view::npos || implDot == std::string_view::npos) {
        return implTail == queryTail;
    }
    return false;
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

bool findImportAliasForModule(const AnalyzedDoc& doc, uint32_t ownerModId, std::string& aliasOut)
{
    if (doc.targetModuleId >= doc.program.modules.size()) {
        return false;
    }
    const auto& mod = doc.program.modules[doc.targetModuleId];
    for (const auto& imp : mod.imports) {
        if (imp.targetModuleId == ownerModId && imp.alias != kInvalidSym) {
            aliasOut = std::string(doc.strings.view(imp.alias));
            return true;
        }
    }
    return false;
}

std::optional<std::string> formatCapForTargetModule(const AnalyzedDoc& doc, CapId cid)
{
    if (cid >= doc.sema.caps.size()) {
        return std::nullopt;
    }
    const auto& cap = doc.sema.caps[cid];
    if (cap.isBuiltin || cap.moduleId == doc.targetModuleId) {
        return cap.nameStr;
    }
    std::string alias;
    if (findImportAliasForModule(doc, cap.moduleId, alias)) {
        return alias + "." + cap.nameStr;
    }
    return std::nullopt;
}

bool containsNonEscapingCstrOrClosure(const TypePool& types, TypeId tid, uint32_t depth = 0U)
{
    if (tid == kErrorType || depth >= 32U) {
        return false;
    }
    switch (types.kindOf(tid)) {
    case TypeKind::CStr:
        return true;
    case TypeKind::FnType: {
        const ClosureKind ck = types.fnTypeInfo(tid).kind;
        return ck != ClosureKind::OwnFn && ck != ClosureKind::OwnFnMut && ck != ClosureKind::OwnFnOnce;
    }
    case TypeKind::Struct:
        for (const auto& f : types.structInfo(tid).fields) {
            if (containsNonEscapingCstrOrClosure(types, f.type, depth + 1U)) {
                return true;
            }
        }
        return false;
    case TypeKind::Enum:
        for (const auto& v : types.enumInfo(tid).variants) {
            for (TypeId pt : v.payloads) {
                if (containsNonEscapingCstrOrClosure(types, pt, depth + 1U)) {
                    return true;
                }
            }
        }
        return false;
    case TypeKind::Distinct:
        return containsNonEscapingCstrOrClosure(types, types.distinctInfo(tid).underlying, depth + 1U);
    case TypeKind::Option:
        return containsNonEscapingCstrOrClosure(types, types.optionInfo(tid).inner, depth + 1U);
    case TypeKind::Vec:
        return containsNonEscapingCstrOrClosure(types, types.vecInfo(tid).elem, depth + 1U);
    case TypeKind::Array:
        return containsNonEscapingCstrOrClosure(types, types.arrayInfo(tid).elem, depth + 1U);
    case TypeKind::Tuple:
        for (TypeId e : types.tupleInfo(tid).elems) {
            if (containsNonEscapingCstrOrClosure(types, e, depth + 1U)) {
                return true;
            }
        }
        return false;
    case TypeKind::ErrorUnion:
        for (TypeId v : types.errorUnionInfo(tid).variants) {
            if (containsNonEscapingCstrOrClosure(types, v, depth + 1U)) {
                return true;
            }
        }
        return false;
    default:
        return false;
    }
}

std::optional<std::string> formatTypeForTargetModuleImpl(const AnalyzedDoc& doc, TypeId tid, uint32_t depth)
{
    if (tid == kErrorType || depth >= 32U) {
        return std::nullopt;
    }
    auto formatNominal = [&](SymId nameSym, uint32_t ownerModId, bool isGenInst,
                             const std::vector<GenericArgDisplay>& genArgs) -> std::optional<std::string> {
        std::string out;
        if (ownerModId != doc.targetModuleId) {
            std::string alias;
            if (!findImportAliasForModule(doc, ownerModId, alias)) {
                return std::nullopt;
            }
            out = alias + ".";
        }
        out += doc.strings.view(nameSym);
        if (isGenInst && !genArgs.empty()) {
            out.push_back('[');
            for (size_t i = 0; i < genArgs.size(); ++i) {
                if (i > 0U) {
                    out += ", ";
                }
                if (genArgs[i].isConst) {
                    out += std::to_string(genArgs[i].constVal);
                } else {
                    auto argStr = formatTypeForTargetModuleImpl(doc, genArgs[i].typeVal, depth + 1U);
                    if (!argStr) {
                        return std::nullopt;
                    }
                    out += *argStr;
                }
            }
            out.push_back(']');
        }
        return out;
    };

    switch (doc.sema.types.kindOf(tid)) {
    case TypeKind::Struct: {
        const auto& si = doc.sema.types.structInfo(tid);
        if (si.declNode == kInvalidNode && doc.strings.view(si.name) == "CError") {
            return std::string("CError");
        }
        return formatNominal(si.name, si.moduleId, si.isGenericInst, si.genericArgs);
    }
    case TypeKind::Enum: {
        const auto& ei = doc.sema.types.enumInfo(tid);
        return formatNominal(ei.name, ei.moduleId, ei.isGenericInst, ei.genericArgs);
    }
    case TypeKind::Distinct: {
        const auto& di = doc.sema.types.distinctInfo(tid);
        return formatNominal(di.name, di.moduleId, di.isGenericInst, di.genericArgs);
    }
    case TypeKind::Option: {
        auto inner = formatTypeForTargetModuleImpl(doc, doc.sema.types.optionInfo(tid).inner, depth + 1U);
        if (!inner) {
            return std::nullopt;
        }
        return "Option[" + *inner + "]";
    }
    case TypeKind::Vec: {
        auto elem = formatTypeForTargetModuleImpl(doc, doc.sema.types.vecInfo(tid).elem, depth + 1U);
        if (!elem) {
            return std::nullopt;
        }
        return "Vec[" + *elem + "]";
    }
    case TypeKind::Array: {
        const auto& ai = doc.sema.types.arrayInfo(tid);
        auto elem = formatTypeForTargetModuleImpl(doc, ai.elem, depth + 1U);
        if (!elem) {
            return std::nullopt;
        }
        return "[" + *elem + "; " + std::to_string(ai.length) + "]";
    }
    case TypeKind::Tuple: {
        const auto& elems = doc.sema.types.tupleInfo(tid).elems;
        if (elems.empty()) {
            return std::string("()");
        }
        std::string out = "(";
        for (size_t i = 0; i < elems.size(); ++i) {
            if (i > 0U) {
                out += ", ";
            }
            auto es = formatTypeForTargetModuleImpl(doc, elems[i], depth + 1U);
            if (!es) {
                return std::nullopt;
            }
            out += *es;
        }
        if (elems.size() == 1U) {
            out.push_back(',');
        }
        out.push_back(')');
        return out;
    }
    case TypeKind::Id: {
        auto tbl = formatTypeForTargetModuleImpl(doc, doc.sema.types.idInfo(tid).tableType, depth + 1U);
        if (!tbl) {
            return std::nullopt;
        }
        return "Id[" + *tbl + "]";
    }
    case TypeKind::Table: {
        const auto& ti = doc.sema.types.tableInfo(tid);
        return formatNominal(ti.name, ti.moduleId, false, {});
    }
    case TypeKind::ErrorUnion: {
        const auto& vars = doc.sema.types.errorUnionInfo(tid).variants;
        std::string out;
        for (size_t i = 0; i < vars.size(); ++i) {
            if (i > 0U) {
                out += " | ";
            }
            auto vs = formatTypeForTargetModuleImpl(doc, vars[i], depth + 1U);
            if (!vs) {
                return std::nullopt;
            }
            out += *vs;
        }
        return out;
    }
    default:
        return doc.sema.types.format(tid, doc.strings);
    }
}

std::optional<std::string> formatTypeForTargetModule(const AnalyzedDoc& doc, TypeId tid)
{
    return formatTypeForTargetModuleImpl(doc, tid, 0U);
}

bool isSpanInsideNestedLambda(const AnalyzedDoc& doc, NodeId fnNode, Span diagSpan)
{
    if (fnNode == kInvalidNode || fnNode >= doc.ast.d.size()) {
        return false;
    }
    const NodeId body = doc.ast.d[fnNode];
    if (body == kInvalidNode || body >= doc.ast.spans.size()) {
        return false;
    }
    const Span bsp = doc.ast.spans[body];
    if (bsp.file != doc.targetFileId) {
        return false;
    }
    const uint32_t bStart = bsp.offset;
    const uint32_t bEnd = bsp.offset + bsp.length;
    for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
        if (doc.ast.kinds[nid] != NodeKind::LambdaExpr) {
            continue;
        }
        const Span lsp = doc.ast.spans[nid];
        if (lsp.file != doc.targetFileId) {
            continue;
        }
        const uint32_t lStart = lsp.offset;
        const uint32_t lEnd = lsp.offset + lsp.length;
        if (lStart >= bStart && lEnd <= bEnd && diagSpan.offset >= lStart && diagSpan.offset <= lEnd) {
            return true;
        }
    }
    return false;
}

CapId resolveCapFromCallAtSpan(const AnalyzedDoc& doc, Span diagSpan, std::string_view rawCap)
{
    constexpr CapId kNoCap = std::numeric_limits<CapId>::max();
    for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
        const Span nsp = doc.ast.spans[nid];
        if (nsp.file != doc.targetFileId || nsp.offset != diagSpan.offset || nsp.length != diagSpan.length) {
            continue;
        }
        if (nid >= doc.sema.nodeTargetKinds.size() || nid >= doc.sema.nodeTargets.size()) {
            continue;
        }
        const TargetKind tk = doc.sema.nodeTargetKinds[nid];
        const uint32_t tgt = doc.sema.nodeTargets[nid];
        if (tk == TargetKind::Fn && tgt < doc.sema.fns.size()) {
            for (CapId cid : doc.sema.fns[tgt].needsCaps) {
                if (cid < doc.sema.caps.size() && doc.sema.caps[cid].nameStr == rawCap) {
                    return cid;
                }
            }
        } else if (tk == TargetKind::CapCall && tgt < doc.sema.capCalls.size()) {
            const CapId cid = doc.sema.capCalls[tgt].capId;
            if (cid < doc.sema.caps.size() && doc.sema.caps[cid].nameStr == rawCap) {
                return cid;
            }
        } else if (tk == TargetKind::ClosureCall && doc.ast.kinds[nid] == NodeKind::CallExpr) {
            const NodeId callee = doc.ast.c[nid];
            if (callee != kInvalidNode && callee < doc.sema.nodeTypes.size()) {
                const TypeId cty = doc.sema.nodeTypes[callee];
                if (cty != kErrorType && doc.sema.types.kindOf(cty) == TypeKind::FnType) {
                    for (CapId cid : doc.sema.types.fnTypeInfo(cty).needsCaps) {
                        if (cid < doc.sema.caps.size() && doc.sema.caps[cid].nameStr == rawCap) {
                            return cid;
                        }
                    }
                }
            }
        }
    }
    return kNoCap;
}

NodeId findEnclosingFnDecl(const AnalyzedDoc& doc, Span diagSpan)
{
    if (doc.targetFileRoot == kInvalidNode || doc.targetFileRoot >= doc.ast.kinds.size()
        || doc.ast.kinds[doc.targetFileRoot] != NodeKind::File) {
        return kInvalidNode;
    }
    NodeId best = kInvalidNode;
    uint32_t bestLen = std::numeric_limits<uint32_t>::max();
    auto checkFn = [&](NodeId fnNode) {
        if (fnNode == kInvalidNode || fnNode >= doc.ast.kinds.size() || doc.ast.kinds[fnNode] != NodeKind::FnDecl) {
            return;
        }
        const NodeId body = doc.ast.d[fnNode];
        if (body == kInvalidNode || body >= doc.ast.spans.size()) {
            return;
        }
        const Span bsp = doc.ast.spans[body];
        if (bsp.file != doc.targetFileId) {
            return;
        }
        const uint32_t bStart = bsp.offset;
        const uint32_t bEnd = bsp.offset + bsp.length;
        if (diagSpan.offset >= bStart && diagSpan.offset <= bEnd && bsp.length <= bestLen) {
            best = fnNode;
            bestLen = bsp.length;
        }
    };
    const uint32_t fs = doc.ast.a[doc.targetFileRoot];
    const uint32_t fc = doc.ast.b[doc.targetFileRoot];
    for (uint32_t i = 0; i < fc; ++i) {
        const uint64_t pos = static_cast<uint64_t>(fs) + static_cast<uint64_t>(i);
        if (pos >= doc.ast.listPool.size()) {
            break;
        }
        const NodeId decl = doc.ast.listPool[static_cast<size_t>(pos)];
        if (decl >= doc.ast.kinds.size()) {
            continue;
        }
        if (doc.ast.kinds[decl] == NodeKind::FnDecl) {
            checkFn(decl);
        } else if (doc.ast.kinds[decl] == NodeKind::ImplDecl) {
            const uint32_t ms = doc.ast.a[decl];
            const uint32_t mc = doc.ast.b[decl];
            for (uint32_t j = 0; j < mc; ++j) {
                const uint64_t mpos = static_cast<uint64_t>(ms) + static_cast<uint64_t>(j);
                if (mpos >= doc.ast.listPool.size()) {
                    break;
                }
                checkFn(doc.ast.listPool[static_cast<size_t>(mpos)]);
            }
        }
    }
    return best;
}

struct CachedDocEntry
{
    uint64_t contentHash = 0;
    uint64_t overlayGen = 0;
    int64_t analysisMs = 0;
    std::shared_ptr<const AnalyzedDoc> doc;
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

    void setTarget(TargetInfo target)
    {
        m_target = target;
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
                              R"("textDocumentSync":{"openClose":true,"change":1,"save":{"includeText":true}},)"
                              R"("hoverProvider":true,)"
                              R"("definitionProvider":true,)"
                              R"("documentSymbolProvider":true,)"
                              R"("completionProvider":{"triggerCharacters":[".","/","@"]},)"
                              R"("documentFormattingProvider":true,)"
                              R"("codeActionProvider":{"codeActionKinds":["quickfix"]})"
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
                || method == "textDocument/formatting" || method == "textDocument/codeAction") {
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
        if (method == "textDocument/codeAction") {
            outMessages.push_back(handleCodeAction(idVal, *params));
            return;
        }

        outMessages.push_back(makeJsonRpcError(idVal, -32601, "Method not found: " + method));
    }

private:
    bool m_initialized = false;
    bool m_shutdownRequested = false;
    bool m_exitRequested = false;
    int m_exitCode = 0;
    TargetInfo m_target = hostTargetInfo();
    uint64_t m_overlayGen = 0;
    std::unordered_map<std::string, std::string> m_overlays;
    std::unordered_map<std::string, std::string> m_uriToCanonPath;
    std::unordered_map<std::string, CachedDocEntry> m_docCache;
    std::unordered_map<std::string, std::shared_ptr<const AnalyzedDoc>> m_lastGoodDocs;
    std::unordered_map<std::string, int64_t> m_lastAnalysisMs;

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

    bool isSlowOrLargeUri(const std::string& uri, std::string_view text) const
    {
        if (isLargeBuffer(text)) {
            return true;
        }
        if (const auto it = m_lastAnalysisMs.find(uri); it != m_lastAnalysisMs.end()) {
            if (it->second > kFastDidChangeThresholdMs) {
                return true;
            }
        }
        return false;
    }

    void updateLastGoodDoc(const std::string& uri, const std::shared_ptr<const AnalyzedDoc>& doc)
    {
        if (!doc || !doc->hasSema) {
            return;
        }
        const auto it = m_lastGoodDocs.find(uri);
        if (it == m_lastGoodDocs.end() || !it->second) {
            m_lastGoodDocs[uri] = doc;
            return;
        }
        const bool newClean = !doc->diags.hasErrors();
        const bool oldClean = !it->second->diags.hasErrors();
        if (newClean) {
            m_lastGoodDocs[uri] = doc;
        } else if (!oldClean) {
            const size_t newErrs = countDiagErrors(doc->diags);
            const size_t oldErrs = countDiagErrors(it->second->diags);
            const size_t newScore = doc->sema.fns.size() + doc->sema.locals.size();
            const size_t oldScore = it->second->sema.fns.size() + it->second->sema.locals.size();
            if (newErrs < oldErrs || (newErrs == oldErrs && newScore >= oldScore)) {
                m_lastGoodDocs[uri] = doc;
            }
        }
    }

    std::shared_ptr<AnalyzedDoc> analyzeUri(const std::string& uri, const std::filesystem::path& targetPath)
    {
        auto doc = std::make_shared<AnalyzedDoc>();
        const std::string canonTarget = targetPath.string();

        LoadOptions loadOpts;
        loadOpts.target = m_target;
        loadOpts.noCodegen = true;
        for (const auto& [ovUri, ovText] : m_overlays) {
            const auto pathIt = m_uriToCanonPath.find(ovUri);
            if (pathIt != m_uriToCanonPath.end() && !pathIt->second.empty()) {
                loadOpts.fileOverlays.emplace(pathIt->second, ovText);
            }
        }

        const bool loaded =
            loadProgram(targetPath, doc->sources, doc->strings, doc->ast, doc->diags, doc->program, loadOpts);
        if (loaded && doc->program.entryModuleId < doc->program.modules.size()) {
            const auto& entryMod = doc->program.modules[doc->program.entryModuleId];
            doc->targetFileId = entryMod.fileId;
            doc->targetFileRoot = entryMod.fileRoot;
            doc->targetModuleId = doc->program.entryModuleId;
            doc->sema = checkProgram(doc->ast, doc->program, doc->strings, doc->diags);
            doc->hasSema = true;
            return doc;
        }

        // Locate the target file in SourceManager if loadProgram added it before failing.
        for (FileId fid = 1U; fid <= doc->sources.fileCount(); ++fid) {
            if (canonicalOrSelf(doc->sources.file(fid).path).string() == canonTarget) {
                doc->targetFileId = fid;
                break;
            }
        }
        if (doc->targetFileId == kInvalidFile) {
            std::string text;
            if (loadTextForUri(uri, text)) {
                doc->targetFileId = doc->sources.addFile(canonTarget, std::move(text));
                const auto toks = lexFile(doc->targetFileId, doc->sources, doc->strings, doc->diags);
                doc->targetFileRoot = parseFile(toks, doc->sources, doc->strings, doc->ast, doc->diags);
            }
        } else if (doc->targetFileRoot == kInvalidNode) {
            for (NodeId nid = 1U; nid < doc->ast.kinds.size(); ++nid) {
                if (doc->ast.kinds[nid] == NodeKind::File && doc->ast.spans[nid].file == doc->targetFileId) {
                    doc->targetFileRoot = nid;
                    break;
                }
            }
            if (doc->targetFileRoot == kInvalidNode) {
                DiagSink scratchDiags;
                const auto toks = lexFile(doc->targetFileId, doc->sources, doc->strings, scratchDiags);
                doc->targetFileRoot = parseFile(toks, doc->sources, doc->strings, doc->ast, scratchDiags);
            }
        }
        return doc;
    }

    std::shared_ptr<AnalyzedDoc> parseSingleFileQuick(const std::string& uri, const std::filesystem::path& targetPath)
    {
        auto doc = std::make_shared<AnalyzedDoc>();
        std::string text;
        if (!loadTextForUri(uri, text)) {
            return doc;
        }
        doc->targetFileId = doc->sources.addFile(targetPath.string(), std::move(text));
        DiagSink scratchDiags;
        const auto toks = lexFile(doc->targetFileId, doc->sources, doc->strings, scratchDiags);
        doc->targetFileRoot = parseFile(toks, doc->sources, doc->strings, doc->ast, scratchDiags);
        return doc;
    }

    std::shared_ptr<const AnalyzedDoc> getOrAnalyzeDoc(const std::string& uri, const std::filesystem::path& targetPath,
                                                       bool forceRefresh)
    {
        std::string currentText;
        const bool hasText = loadTextForUri(uri, currentText);
        const uint64_t contentHash = hasText ? hashContent(currentText) : 0ULL;
        const bool isOverlay = m_overlays.contains(uri);

        if (!forceRefresh && isOverlay) {
            if (const auto it = m_docCache.find(uri); it != m_docCache.end()) {
                if (it->second.doc && it->second.contentHash == contentHash && it->second.overlayGen == m_overlayGen) {
                    return it->second.doc;
                }
            }
        }

        const auto t0 = std::chrono::steady_clock::now();
        std::shared_ptr<const AnalyzedDoc> doc = analyzeUri(uri, targetPath);
        const auto t1 = std::chrono::steady_clock::now();
        const int64_t elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

        if (isOverlay) {
            if (doc->hasSema) {
                m_lastAnalysisMs[uri] = elapsedMs;
            } else if (const auto msIt = m_lastAnalysisMs.find(uri); msIt != m_lastAnalysisMs.end()) {
                msIt->second = std::max(msIt->second, elapsedMs);
            } else {
                m_lastAnalysisMs[uri] = elapsedMs;
            }
            m_docCache[uri] = CachedDocEntry{contentHash, m_overlayGen, elapsedMs, doc};
            updateLastGoodDoc(uri, doc);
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
        ++m_overlayGen;
        const auto doc = getOrAnalyzeDoc(uri, *targetPath, /*forceRefresh=*/true);
        outMessages.push_back(buildPublishDiagnosticsNotification(uri, *doc));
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
        bool updated = false;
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
            updated = true;
        }
        m_uriToCanonPath[uri] = targetPath->string();
        if (updated) {
            ++m_overlayGen;
        }
        const auto ovIt = m_overlays.find(uri);
        const std::string_view curText =
            (ovIt != m_overlays.end()) ? std::string_view(ovIt->second) : std::string_view{};
        // Update the overlay immediately on large or slow files and defer full diagnostics to `didSave`.
        if (isSlowOrLargeUri(uri, curText)) {
            return;
        }
        const auto doc = getOrAnalyzeDoc(uri, *targetPath, /*forceRefresh=*/false);
        outMessages.push_back(buildPublishDiagnosticsNotification(uri, *doc));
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
        ++m_overlayGen;
        const auto doc = getOrAnalyzeDoc(uri, *targetPath, /*forceRefresh=*/true);
        outMessages.push_back(buildPublishDiagnosticsNotification(uri, *doc));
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
        m_docCache.erase(uri);
        m_lastGoodDocs.erase(uri);
        m_lastAnalysisMs.erase(uri);
        ++m_overlayGen;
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
        const auto doc = getOrAnalyzeDoc(uri, *targetPath, /*forceRefresh=*/false);
        const ResolvedSymbol sym = resolveAtPosition(*doc, line0, char0);
        if (!sym.hasHover) {
            return makeJsonRpcResult(idVal, "null");
        }
        std::string res = "{\"contents\":{\"kind\":\"markdown\",\"value\":";
        appendJsonString(res, sym.hoverMarkdown);
        res += "}";
        if (sym.hoverRange.file != kInvalidFile) {
            res += ",\"range\":";
            appendRangeJson(res, spanToRange(doc->sources, sym.hoverRange));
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
        const auto doc = getOrAnalyzeDoc(uri, *targetPath, /*forceRefresh=*/false);
        const ResolvedSymbol sym = resolveAtPosition(*doc, line0, char0);
        if (!sym.hasDef || sym.defSpan.file == kInvalidFile || sym.defSpan.file > doc->sources.fileCount()) {
            return makeJsonRpcResult(idVal, "null");
        }
        const std::string& defPath = doc->sources.file(sym.defSpan.file).path;
        const std::string defUri = encodeFileUri(defPath);
        const LspRange defRange = spanToRange(doc->sources, sym.defSpan);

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
        std::shared_ptr<const AnalyzedDoc> docPtr;
        std::string currentText;
        const bool hasText = loadTextForUri(uri, currentText);
        const uint64_t contentHash = hasText ? hashContent(currentText) : 0ULL;
        if (const auto cit = m_docCache.find(uri); cit != m_docCache.end()) {
            if (cit->second.doc && cit->second.contentHash == contentHash && cit->second.overlayGen == m_overlayGen) {
                docPtr = cit->second.doc;
            }
        }
        if (!docPtr) {
            if (hasText && isSlowOrLargeUri(uri, currentText)) {
                docPtr = parseSingleFileQuick(uri, *targetPath);
                if (docPtr->targetFileRoot == kInvalidNode) {
                    if (const auto lgit = m_lastGoodDocs.find(uri); lgit != m_lastGoodDocs.end() && lgit->second) {
                        docPtr = lgit->second;
                    }
                }
            } else {
                docPtr = getOrAnalyzeDoc(uri, *targetPath, /*forceRefresh=*/false);
            }
        }
        const AnalyzedDoc& doc = *docPtr;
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
                const std::string targetName = (targetNode != kInvalidNode && targetNode < doc.ast.names.size()
                                                && doc.ast.names[targetNode] != kInvalidSym)
                    ? std::string(doc.strings.view(doc.ast.names[targetNode]))
                    : std::string("type");
                if (traitNode != kInvalidNode && traitNode < doc.ast.names.size()
                    && doc.ast.names[traitNode] != kInvalidSym) {
                    name = "impl " + std::string(doc.strings.view(doc.ast.names[traitNode])) + " for " + targetName;
                } else {
                    name = "impl " + targetName;
                }
                hasChildren = true;
                childKind = NodeKind::FnDecl;
                childLspKind = 6; // Method
            } else if (dk == NodeKind::CapHandlerDecl) {
                lspKind = 23; // Struct
                const NodeId capNode = doc.ast.c[decl];
                const std::string capName =
                    (capNode != kInvalidNode && capNode < doc.ast.names.size() && doc.ast.names[capNode] != kInvalidSym)
                    ? std::string(doc.strings.view(doc.ast.names[capNode]))
                    : std::string("Cap");
                const std::string hname = (doc.ast.names[decl] != kInvalidSym)
                    ? std::string(doc.strings.view(doc.ast.names[decl]))
                    : std::string("Handler");
                name = "impl " + capName + " as " + hname;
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

    std::optional<Span> findEnclosingBodyByName(const AnalyzedDoc& doc, std::string_view fnName,
                                                std::string_view implTarget, uint32_t approxOffset) const
    {
        if (doc.targetFileId == kInvalidFile || fnName.empty()) {
            return std::nullopt;
        }
        std::optional<Span> best;
        uint64_t bestDist = std::numeric_limits<uint64_t>::max();
        for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
            const NodeKind k = doc.ast.kinds[nid];
            const Span sp = doc.ast.spans[nid];
            if (sp.file != doc.targetFileId || sp.length == 0U) {
                continue;
            }
            if (k == NodeKind::ImplDecl && !implTarget.empty()) {
                const NodeId targetNode = doc.ast.c[nid];
                if (targetNode == kInvalidNode || targetNode >= doc.ast.kinds.size()
                    || doc.ast.names[targetNode] == kInvalidSym) {
                    continue;
                }
                if (!typeNamesMatch(doc.strings.view(doc.ast.names[targetNode]), implTarget)) {
                    continue;
                }
                const uint32_t ms = doc.ast.a[nid];
                const uint32_t mc = doc.ast.b[nid];
                for (uint32_t i = 0; i < mc; ++i) {
                    const uint64_t idx = static_cast<uint64_t>(ms) + static_cast<uint64_t>(i);
                    if (idx >= doc.ast.listPool.size()) {
                        break;
                    }
                    const NodeId fnNode = doc.ast.listPool[static_cast<size_t>(idx)];
                    if (fnNode < doc.ast.kinds.size() && doc.ast.kinds[fnNode] == NodeKind::FnDecl
                        && doc.ast.names[fnNode] != kInvalidSym && doc.strings.view(doc.ast.names[fnNode]) == fnName) {
                        const Span msp = doc.ast.spans[fnNode];
                        const uint64_t dist =
                            (msp.offset >= approxOffset) ? (msp.offset - approxOffset) : (approxOffset - msp.offset);
                        if (dist < bestDist) {
                            bestDist = dist;
                            best = msp;
                        }
                    }
                }
                continue;
            }
            if (k == NodeKind::FnDecl && implTarget.empty() && doc.ast.names[nid] != kInvalidSym
                && doc.strings.view(doc.ast.names[nid]) == fnName) {
                const uint64_t dist =
                    (sp.offset >= approxOffset) ? (sp.offset - approxOffset) : (approxOffset - sp.offset);
                if (dist < bestDist) {
                    bestDist = dist;
                    best = sp;
                }
            } else if (k == NodeKind::TestDecl && fnName.starts_with("test")) {
                std::string rawName;
                if (doc.ast.names[nid] != kInvalidSym) {
                    if (!unquoteStringLit(doc.strings.view(doc.ast.names[nid]), rawName)) {
                        rawName = std::string(doc.strings.view(doc.ast.names[nid]));
                    }
                }
                const std::string fullTest = "test \"" + rawName + "\"";
                if (fnName == fullTest || fnName == "test") {
                    const uint64_t dist =
                        (sp.offset >= approxOffset) ? (sp.offset - approxOffset) : (approxOffset - sp.offset);
                    if (dist < bestDist) {
                        bestDist = dist;
                        best = sp;
                    }
                }
            }
        }
        return best;
    }

    template<typename AddFn>
    void addImplMethodsForType(const AnalyzedDoc& doc, std::string_view typeName, std::optional<uint32_t> ownerModId,
                               AddFn&& addItem) const
    {
        if (typeName.empty()) {
            return;
        }
        constexpr uint32_t kUnknownMod = std::numeric_limits<uint32_t>::max();
        auto moduleIdForFile = [&](FileId fid) -> uint32_t {
            for (uint32_t mid = 0; mid < doc.program.modules.size(); ++mid) {
                if (doc.program.modules[mid].fileId == fid) {
                    return mid;
                }
            }
            return kUnknownMod;
        };

        auto isTraitVisible = [&](NodeId traitNode) -> bool {
            if (!doc.hasSema || traitNode == kInvalidNode || traitNode >= doc.ast.names.size()
                || doc.ast.names[traitNode] == kInvalidSym) {
                return true;
            }
            const std::string_view rawTrait = doc.strings.view(doc.ast.names[traitNode]);
            const size_t dotPos = rawTrait.rfind('.');
            const std::string_view traitTail =
                (dotPos == std::string_view::npos) ? rawTrait : rawTrait.substr(dotPos + 1U);
            bool sawMatch = false;
            for (const auto& tr : doc.sema.traits) {
                if (tr.nameStr != traitTail) {
                    continue;
                }
                sawMatch = true;
                if (tr.isPub || tr.moduleId == doc.targetModuleId) {
                    return true;
                }
            }
            return !sawMatch;
        };

        for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
            if (doc.ast.kinds[nid] != NodeKind::ImplDecl) {
                continue;
            }
            const NodeId targetNode = doc.ast.c[nid];
            if (targetNode == kInvalidNode || targetNode >= doc.ast.kinds.size()) {
                continue;
            }
            std::string_view implTargetName;
            if (doc.ast.kinds[targetNode] == NodeKind::TypePath && doc.ast.names[targetNode] != kInvalidSym) {
                implTargetName = doc.strings.view(doc.ast.names[targetNode]);
            } else {
                continue;
            }
            if (!typeNamesMatch(implTargetName, typeName)) {
                continue;
            }
            const NodeId traitNode = doc.ast.d[nid];
            const bool isTraitImpl = (traitNode != kInvalidNode);
            const uint32_t implModId = moduleIdForFile(doc.ast.spans[nid].file);
            const bool sameModule = !doc.hasSema || (implModId != kUnknownMod && implModId == doc.targetModuleId);

            if (doc.hasSema && ownerModId.has_value() && implModId != kUnknownMod && !isTraitImpl
                && implModId != *ownerModId && implModId != doc.targetModuleId) {
                continue;
            }
            if (isTraitImpl && !isTraitVisible(traitNode)) {
                continue;
            }

            const uint32_t ms = doc.ast.a[nid];
            const uint32_t mc = doc.ast.b[nid];
            for (uint32_t i = 0; i < mc; ++i) {
                const uint64_t idx = static_cast<uint64_t>(ms) + static_cast<uint64_t>(i);
                if (idx >= doc.ast.listPool.size()) {
                    break;
                }
                const NodeId fnNode = doc.ast.listPool[static_cast<size_t>(idx)];
                if (fnNode >= doc.ast.kinds.size() || doc.ast.kinds[fnNode] != NodeKind::FnDecl
                    || doc.ast.names[fnNode] == kInvalidSym) {
                    continue;
                }
                const bool isPub = (doc.ast.flags[fnNode] & kFlagPub) != 0U;
                if (!sameModule && !isTraitImpl && !isPub) {
                    continue;
                }
                const std::string_view mName = doc.strings.view(doc.ast.names[fnNode]);
                std::string sig;
                if (doc.hasSema && fnNode < doc.sema.nodeTargetKinds.size()
                    && doc.sema.nodeTargetKinds[fnNode] == TargetKind::Fn) {
                    const uint32_t fnIdx = doc.sema.nodeTargets[fnNode];
                    if (fnIdx < doc.sema.fns.size()) {
                        sig = formatFnSig(doc.sema.fns[fnIdx], doc.sema, doc.strings);
                    }
                }
                if (sig.empty()) {
                    sig = formatAstFnSig(doc.ast, doc.strings, fnNode);
                }
                addItem(std::string(mName), 2 /* Method */, std::move(sig));
            }
        }
    }

    template<typename AddFn>
    void addAstStructOrTableOrEnumMembers(const AnalyzedDoc& doc, std::string_view typeName, bool isValueReceiver,
                                          std::optional<FileId> allowedFileId, bool requirePub, AddFn&& addItem) const
    {
        if (typeName.empty()) {
            return;
        }
        for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
            const NodeKind dk = doc.ast.kinds[nid];
            if (dk != NodeKind::StructDecl && dk != NodeKind::TableDecl && dk != NodeKind::EnumDecl) {
                continue;
            }
            if (allowedFileId.has_value() && doc.ast.spans[nid].file != *allowedFileId) {
                continue;
            }
            if (requirePub && (doc.ast.flags[nid] & kFlagPub) == 0U) {
                continue;
            }
            if (doc.ast.names[nid] == kInvalidSym) {
                continue;
            }
            const std::string_view declName = doc.strings.view(doc.ast.names[nid]);
            if (!typeNamesMatch(declName, typeName)) {
                continue;
            }
            const uint32_t cs = doc.ast.a[nid];
            const uint32_t cc = doc.ast.b[nid];
            if (dk == NodeKind::StructDecl && isValueReceiver) {
                for (uint32_t i = 0; i < cc; ++i) {
                    const uint64_t idx = static_cast<uint64_t>(cs) + static_cast<uint64_t>(i);
                    if (idx >= doc.ast.listPool.size()) {
                        break;
                    }
                    const NodeId fd = doc.ast.listPool[static_cast<size_t>(idx)];
                    if (fd < doc.ast.kinds.size() && doc.ast.kinds[fd] == NodeKind::FieldDecl
                        && doc.ast.names[fd] != kInvalidSym) {
                        addItem(std::string(doc.strings.view(doc.ast.names[fd])), 5 /* Field */,
                                formatAstType(doc.ast, doc.strings, doc.ast.a[fd]));
                    }
                }
            } else if (dk == NodeKind::TableDecl) {
                if (isValueReceiver) {
                    addItem("col", 5 /* Field */, "table columns");
                } else {
                    addItem("new", 2 /* Method */, "fn new(cap: usize) -> " + std::string(declName));
                }
            } else if (dk == NodeKind::EnumDecl && !isValueReceiver) {
                for (uint32_t i = 0; i < cc; ++i) {
                    const uint64_t idx = static_cast<uint64_t>(cs) + static_cast<uint64_t>(i);
                    if (idx >= doc.ast.listPool.size()) {
                        break;
                    }
                    const NodeId vn = doc.ast.listPool[static_cast<size_t>(idx)];
                    if (vn < doc.ast.kinds.size() && doc.ast.kinds[vn] == NodeKind::Variant
                        && doc.ast.names[vn] != kInvalidSym) {
                        addItem(std::string(doc.strings.view(doc.ast.names[vn])), 20 /* EnumMember */,
                                std::string(declName));
                    }
                }
            }
        }
    }

    template<typename AddFn>
    void addMembersForSemaType(const AnalyzedDoc& doc, TypeId tid, bool isValueReceiver, AddFn&& addItem) const
    {
        if (tid == kErrorType) {
            return;
        }
        auto addSpan = [&](std::span<const BuiltinMember> list) {
            for (const auto& m : list) {
                addItem(std::string(m.name), m.kind, std::string(m.detail));
            }
        };
        const TypeKind tk = doc.sema.types.kindOf(tid);
        if (isValueReceiver) {
            // Stria supports dot projection on struct fields, table `.col`, table rows, and SIMD lanes.
            switch (tk) {
            case TypeKind::Struct: {
                const auto& si = doc.sema.types.structInfo(tid);
                for (const auto& f : si.fields) {
                    addItem(std::string(doc.strings.view(f.name)), 5 /* Field */,
                            doc.sema.types.format(f.type, doc.strings));
                }
                break;
            }
            case TypeKind::Table:
                addItem("col", 5 /* Field */, "table columns");
                break;
            case TypeKind::TableRow: {
                const TypeId tblTy = doc.sema.types.tableRowTarget(tid);
                if (tblTy != kErrorType && doc.sema.types.kindOf(tblTy) == TypeKind::Table) {
                    for (const auto& col : doc.sema.types.tableInfo(tblTy).cols) {
                        addItem(std::string(doc.strings.view(col.name)), 5 /* Field */,
                                doc.sema.types.format(col.type, doc.strings));
                    }
                }
                break;
            }
            case TypeKind::SimdVec: {
                const auto& sv = doc.sema.types.simdVecInfo(tid);
                const std::string elemStr = doc.sema.types.format(sv.elem, doc.strings);
                if (sv.lanes <= 4U) {
                    static constexpr const char* kLanes[] = {"x", "y", "z", "w"};
                    for (uint32_t li = 0; li < sv.lanes; ++li) {
                        addItem(kLanes[li], 5 /* Field */, elemStr);
                    }
                }
                break;
            }
            default:
                break;
            }
            return;
        }

        switch (tk) {
        case TypeKind::Struct: {
            const auto& si = doc.sema.types.structInfo(tid);
            const std::string_view sname = doc.strings.view(si.name);
            if (si.isLinear) {
                addItem("unpack", 2 /* Method */, "fn unpack(move v: " + std::string(sname) + ")");
            }
            addImplMethodsForType(doc, sname, si.moduleId, addItem);
            break;
        }
        case TypeKind::Table: {
            const auto& ti = doc.sema.types.tableInfo(tid);
            const std::string_view tname = doc.strings.view(ti.name);
            addItem("new", 2 /* Method */, "fn new(cap: usize) -> " + std::string(tname));
            addImplMethodsForType(doc, tname, ti.moduleId, addItem);
            break;
        }
        case TypeKind::Enum: {
            const auto& ei = doc.sema.types.enumInfo(tid);
            const std::string_view ename = doc.strings.view(ei.name);
            for (const auto& v : ei.variants) {
                std::string detail = std::string(ename) + "." + std::string(doc.strings.view(v.name));
                if (!v.payloads.empty()) {
                    detail.push_back('(');
                    for (size_t pi = 0; pi < v.payloads.size(); ++pi) {
                        if (pi > 0U) {
                            detail += ", ";
                        }
                        detail += doc.sema.types.format(v.payloads[pi], doc.strings);
                    }
                    detail.push_back(')');
                }
                addItem(std::string(doc.strings.view(v.name)), 20 /* EnumMember */, std::move(detail));
            }
            addImplMethodsForType(doc, ename, ei.moduleId, addItem);
            break;
        }
        case TypeKind::Distinct: {
            const auto& di = doc.sema.types.distinctInfo(tid);
            const std::string_view dname = doc.strings.view(di.name);
            const std::string underlying = doc.sema.types.format(di.underlying, doc.strings);
            addItem("new", 2 /* Method */, "fn new(v: " + underlying + ") -> " + std::string(dname));
            addItem("raw", 2 /* Method */, "fn raw(v: " + std::string(dname) + ") -> " + underlying);
            addImplMethodsForType(doc, dname, di.moduleId, addItem);
            break;
        }
        case TypeKind::Vec:
            addSpan(kVecAllMethods);
            addImplMethodsForType(doc, "Vec", std::nullopt, addItem);
            break;
        case TypeKind::TempVec:
            addSpan(kTempVecAllMethods);
            break;
        case TypeKind::String:
            addSpan(kStringAllMethods);
            addImplMethodsForType(doc, "String", std::nullopt, addItem);
            break;
        case TypeKind::TempStr:
            addSpan(kTempStrAllMethods);
            break;
        case TypeKind::Str:
            addImplMethodsForType(doc, "Str", std::nullopt, addItem);
            break;
        case TypeKind::BumpArena:
            addSpan(kBumpArenaAllMethods);
            break;
        case TypeKind::Atomic:
            addSpan(kAtomicAllMethods);
            break;
        case TypeKind::WeakLock:
            addSpan(kWeakLockMethods);
            break;
        case TypeKind::Option:
            addSpan(kOptionMembers);
            addImplMethodsForType(doc, "Option", std::nullopt, addItem);
            break;
        case TypeKind::ScopeHandle:
            addSpan(kScopeMethods);
            break;
        case TypeKind::Task:
            addSpan(kTaskMethods);
            break;
        case TypeKind::JoinHandle:
            addSpan(kJoinHandleMethods);
            break;
        case TypeKind::ArcBox:
            addSpan(kArcBoxMethods);
            break;
        case TypeKind::WeakBox:
            addSpan(kWeakBoxMethods);
            break;
        case TypeKind::ErrorTrace:
            addSpan(kErrorTraceMethods);
            break;
        case TypeKind::CPtr:
            addSpan(kCPtrAllMethods);
            break;
        case TypeKind::CFn:
            addSpan(kCFnAllMethods);
            break;
        case TypeKind::Id:
            addSpan(kIdMembers);
            break;
        case TypeKind::SimdVec: {
            const auto& sv = doc.sema.types.simdVecInfo(tid);
            const std::string elemStr = doc.sema.types.format(sv.elem, doc.strings);
            addItem("new", 2 /* Method */, "fn new(...) -> Self");
            addItem("splat", 2 /* Method */, "fn splat(v: " + elemStr + ") -> Self");
            addItem("load", 2 /* Method */, "fn load(src: view [" + elemStr + "], off: usize) -> Self");
            addItem("store", 2 /* Method */, "fn store(v: Self, inout dst: view mut [" + elemStr + "], off: usize)");
            break;
        }
        default: {
            const std::string formatted = doc.sema.types.format(tid, doc.strings);
            addSpan(builtinNamespaceMembers(formatted));
            addImplMethodsForType(doc, formatted, std::nullopt, addItem);
            break;
        }
        }
    }

    struct ResolvedLexOwner
    {
        std::string_view typeName;
        std::optional<uint32_t> modId;
        std::optional<FileId> fileId;
        bool valid = false;
    };

    struct SteppedAstField
    {
        std::string typeText;
        std::optional<uint32_t> ownerMod;
        std::optional<FileId> ownerFile;
    };

    ResolvedLexOwner resolveLexOwner(const AnalyzedDoc& doc, std::string_view rawType, std::optional<uint32_t> curMod,
                                     std::optional<FileId> curFile) const
    {
        const std::string_view baseTy = stripGenericSuffix(rawType);
        if (baseTy.empty()) {
            return {};
        }
        const size_t dotPos = baseTy.find('.');
        if (dotPos != std::string_view::npos) {
            const std::string_view modAlias = baseTy.substr(0, dotPos);
            const std::string_view typeTail = baseTy.substr(dotPos + 1U);
            if (curMod.has_value() && *curMod < doc.program.modules.size()) {
                for (const auto& imp : doc.program.modules[*curMod].imports) {
                    if (doc.strings.view(imp.alias) == modAlias) {
                        const uint32_t tgtMod = imp.targetModuleId;
                        const std::optional<FileId> tgtFile = (tgtMod < doc.program.modules.size())
                            ? std::optional<FileId>(doc.program.modules[tgtMod].fileId)
                            : std::nullopt;
                        return ResolvedLexOwner{typeTail, tgtMod, tgtFile, !typeTail.empty()};
                    }
                }
            }
            return {};
        }
        return ResolvedLexOwner{baseTy, curMod, curFile, true};
    }

    TypeId resolveLexSemaType(const AnalyzedDoc& doc, std::string_view rawType, std::optional<uint32_t> curMod,
                              std::optional<FileId> curFile) const
    {
        if (!doc.hasSema) {
            return kErrorType;
        }
        const ResolvedLexOwner owner = resolveLexOwner(doc, rawType, curMod, curFile);
        if (!owner.valid || !owner.modId.has_value()) {
            return kErrorType;
        }
        for (TypeId tid : doc.sema.types.allStructTypes()) {
            const auto& si = doc.sema.types.structInfo(tid);
            if (si.moduleId == *owner.modId && !si.isGenericInst && doc.strings.view(si.name) == owner.typeName) {
                return tid;
            }
        }
        for (TypeId tid : doc.sema.types.allTableTypes()) {
            const auto& ti = doc.sema.types.tableInfo(tid);
            if (ti.moduleId == *owner.modId && doc.strings.view(ti.name) == owner.typeName) {
                return tid;
            }
        }
        for (const auto& ta : doc.sema.typeAliases) {
            if (ta.moduleId == *owner.modId && doc.strings.view(ta.name) == owner.typeName && ta.target != kErrorType) {
                return ta.target;
            }
        }
        return kErrorType;
    }

    bool isAstTableType(const AnalyzedDoc& doc, std::string_view rawType, std::optional<uint32_t> curMod,
                        std::optional<FileId> curFile) const
    {
        const ResolvedLexOwner owner = resolveLexOwner(doc, rawType, curMod, curFile);
        if (!owner.valid) {
            return false;
        }
        if (doc.hasSema) {
            const TypeId tid = resolveLexSemaType(doc, rawType, curMod, curFile);
            if (tid != kErrorType) {
                return doc.sema.types.kindOf(tid) == TypeKind::Table;
            }
        }
        for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
            if (doc.ast.kinds[nid] != NodeKind::TableDecl || doc.ast.names[nid] == kInvalidSym) {
                continue;
            }
            if (owner.fileId.has_value() && doc.ast.spans[nid].file != *owner.fileId) {
                continue;
            }
            if (doc.strings.view(doc.ast.names[nid]) == owner.typeName) {
                return true;
            }
        }
        return false;
    }

    template<typename AddFn>
    void addAstTableColumns(const AnalyzedDoc& doc, std::string_view rawType, std::optional<uint32_t> curMod,
                            std::optional<FileId> curFile, AddFn&& addItem) const
    {
        const ResolvedLexOwner owner = resolveLexOwner(doc, rawType, curMod, curFile);
        if (!owner.valid) {
            return;
        }
        if (doc.hasSema) {
            const TypeId tid = resolveLexSemaType(doc, rawType, curMod, curFile);
            if (tid != kErrorType && doc.sema.types.kindOf(tid) == TypeKind::Table) {
                for (const auto& col : doc.sema.types.tableInfo(tid).cols) {
                    addItem(std::string(doc.strings.view(col.name)), 5 /* Field */,
                            doc.sema.types.format(col.type, doc.strings));
                }
                return;
            }
        }
        for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
            if (doc.ast.kinds[nid] != NodeKind::TableDecl || doc.ast.names[nid] == kInvalidSym) {
                continue;
            }
            if (owner.fileId.has_value() && doc.ast.spans[nid].file != *owner.fileId) {
                continue;
            }
            if (doc.strings.view(doc.ast.names[nid]) != owner.typeName) {
                continue;
            }
            const uint32_t cs = doc.ast.a[nid];
            const uint32_t cc = doc.ast.b[nid];
            for (uint32_t ci = 0U; ci < cc; ++ci) {
                const uint64_t idx = static_cast<uint64_t>(cs) + static_cast<uint64_t>(ci);
                if (idx >= doc.ast.listPool.size()) {
                    break;
                }
                const NodeId cd = doc.ast.listPool[static_cast<size_t>(idx)];
                if (cd < doc.ast.kinds.size() && doc.ast.kinds[cd] == NodeKind::ColDecl
                    && doc.ast.names[cd] != kInvalidSym) {
                    addItem(std::string(doc.strings.view(doc.ast.names[cd])), 5 /* Field */,
                            formatAstType(doc.ast, doc.strings, doc.ast.a[cd]));
                }
            }
        }
    }

    template<typename AddFn>
    void addMembersForLexTypeText(const AnalyzedDoc* refDoc, std::string_view rawTypeText,
                                  std::optional<uint32_t> curMod, std::optional<FileId> curFile, AddFn&& addItem) const
    {
        if (rawTypeText.empty()) {
            return;
        }
        const std::string_view baseTy = stripGenericSuffix(rawTypeText);
        std::string_view simdElem;
        if (const uint32_t lanes = simdLaneCountForName(baseTy, simdElem); lanes > 0U && lanes <= 4U) {
            static constexpr const char* kLanes[] = {"x", "y", "z", "w"};
            for (uint32_t li = 0; li < lanes; ++li) {
                addItem(kLanes[li], 5 /* Field */, std::string(simdElem));
            }
            return;
        }
        if (refDoc == nullptr) {
            return;
        }
        const ResolvedLexOwner owner = resolveLexOwner(*refDoc, rawTypeText, curMod, curFile);
        if (!owner.valid) {
            return;
        }
        if (refDoc->hasSema) {
            const TypeId tid = resolveLexSemaType(*refDoc, rawTypeText, curMod, curFile);
            if (tid != kErrorType) {
                addMembersForSemaType(*refDoc, tid, /*isValueReceiver=*/true, addItem);
                return;
            }
        }
        const bool needPub = owner.modId.has_value() && (*owner.modId != refDoc->targetModuleId);
        addAstStructOrTableOrEnumMembers(*refDoc, owner.typeName, /*isValueReceiver=*/true, owner.fileId, needPub,
                                         addItem);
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

        std::string currentText;
        const bool hasText = loadTextForUri(uri, currentText);
        const uint64_t contentHash = hasText ? hashContent(currentText) : 0ULL;

        std::shared_ptr<const AnalyzedDoc> curDoc;
        bool cacheHit = false;
        if (const auto cit = m_docCache.find(uri); cit != m_docCache.end()) {
            if (cit->second.doc && cit->second.contentHash == contentHash && cit->second.overlayGen == m_overlayGen) {
                curDoc = cit->second.doc;
                cacheHit = true;
            }
        }
        if (!cacheHit) {
            if (!isSlowOrLargeUri(uri, currentText)) {
                curDoc = getOrAnalyzeDoc(uri, *targetPath, /*forceRefresh=*/false);
            }
        }

        std::shared_ptr<const AnalyzedDoc> lastGoodDoc;
        if (const auto lgit = m_lastGoodDocs.find(uri); lgit != m_lastGoodDocs.end()) {
            lastGoodDoc = lgit->second;
        }

        // Select the richest semantic document for module and type lookups.
        const AnalyzedDoc* semaDoc = nullptr;
        if (curDoc && curDoc->hasSema && !curDoc->diags.hasErrors()) {
            semaDoc = curDoc.get();
        } else if (lastGoodDoc && lastGoodDoc->hasSema) {
            semaDoc = lastGoodDoc.get();
        } else if (curDoc && curDoc->hasSema) {
            semaDoc = curDoc.get();
        }
        const AnalyzedDoc* astDoc = (semaDoc != nullptr) ? semaDoc : curDoc.get();

        // Compute the cursor offset directly on the current buffer text.
        uint32_t offset = 0;
        if (hasText) {
            offset = positionToOffsetInText(currentText, line0, char0);
        } else if (curDoc && curDoc->targetFileId != kInvalidFile
                   && curDoc->targetFileId <= curDoc->sources.fileCount()) {
            const auto& sf = curDoc->sources.file(curDoc->targetFileId);
            currentText = sf.content;
            offset = positionToOffset(sf, line0, char0);
        }

        const CompletionCursorContext cursorCtx = extractCompletionContext(currentText, offset);
        if (cursorCtx.inCommentOrString) {
            return makeJsonRpcResult(idVal, R"({"isIncomplete":false,"items":[]})");
        }
        const std::string& prefix = cursorCtx.prefix;
        const LexScopeResult lexScope = scanLexicalScope(currentText, cursorCtx.offset, cursorCtx.prefixStart);

        struct CompletionCandidate
        {
            std::string label;
            int kind = 1;
            std::string detail;
        };
        std::vector<CompletionCandidate> items;
        std::unordered_set<std::string> seen;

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

        auto addBuiltinList = [&](std::span<const BuiltinMember> list) {
            for (const auto& m : list) {
                addItem(std::string(m.name), m.kind, std::string(m.detail));
            }
        };

        auto findLexLocal = [&](std::string_view varName) -> const LexLocal* {
            for (const auto& loc : lexScope.locals) {
                if (loc.name == varName) {
                    return &loc;
                }
            }
            return nullptr;
        };

        std::unordered_set<uint32_t> curDocCatchLocals;
        if (curDoc && curDoc->hasSema) {
            for (const auto& ci : curDoc->sema.catches) {
                if (ci.errLocalId != 0U) {
                    curDocCatchLocals.insert(ci.errLocalId);
                }
                if (ci.traceLocalId != 0U) {
                    curDocCatchLocals.insert(ci.traceLocalId);
                }
            }
        }

        // Resolve a local variable's Sema TypeId from `curDoc` or from `lastGoodDoc` when in lexical scope.
        auto lookupSemaLocalType = [&](std::string_view varName, const AnalyzedDoc*& outDoc) -> TypeId {
            if (curDoc && curDoc->hasSema) {
                const auto enc = findEnclosingBodySpan(*curDoc, cursorCtx.offset);
                if (enc.has_value()) {
                    const uint32_t bodyStart = enc->offset;
                    const uint32_t bodyEnd = enc->offset + enc->length;
                    TypeId found = kErrorType;
                    for (size_t li = 1U; li < curDoc->sema.locals.size(); ++li) {
                        const auto& loc = curDoc->sema.locals[li];
                        if (curDocCatchLocals.contains(static_cast<uint32_t>(li))
                            && cursorCtx.offset > loc.span.offset + loc.span.length) {
                            continue;
                        }
                        if (loc.span.file == curDoc->targetFileId && loc.span.offset >= bodyStart
                            && loc.span.offset <= bodyEnd && loc.span.offset < cursorCtx.prefixStart
                            && loc.span.offset < lexScope.pendingLetStartOffset
                            && !isOffsetInClosedBraceRange(loc.span.offset, lexScope.closedBraceRanges)
                            && curDoc->strings.view(loc.name) == varName && loc.type != kErrorType) {
                            found = loc.type;
                        }
                    }
                    if (found != kErrorType) {
                        outDoc = curDoc.get();
                        return found;
                    }
                }
            }
            const LexLocal* lexMatch = findLexLocal(varName);
            if (lexMatch != nullptr && lastGoodDoc && lastGoodDoc->hasSema && lexScope.inFunction
                && !lexScope.enclosingFnName.empty()) {
                const auto enc = findEnclosingBodyByName(*lastGoodDoc, lexScope.enclosingFnName,
                                                         lexScope.enclosingImplTarget, cursorCtx.offset);
                if (enc.has_value()) {
                    const uint32_t bodyStart = enc->offset;
                    const uint32_t bodyEnd = enc->offset + enc->length;
                    const uint32_t lexRelOff = (lexMatch->nameEndOffset >= lexScope.enclosingFnStartOffset)
                        ? (lexMatch->nameEndOffset - lexScope.enclosingFnStartOffset)
                        : 0U;
                    TypeId bestTy = kErrorType;
                    bool bestParamMatch = false;
                    uint64_t bestDist = std::numeric_limits<uint64_t>::max();
                    for (size_t li = 1U; li < lastGoodDoc->sema.locals.size(); ++li) {
                        const auto& loc = lastGoodDoc->sema.locals[li];
                        if (loc.span.file == lastGoodDoc->targetFileId && loc.span.offset >= bodyStart
                            && loc.span.offset <= bodyEnd && lastGoodDoc->strings.view(loc.name) == varName
                            && loc.type != kErrorType) {
                            const bool paramMatch = (loc.isParam == lexMatch->isParam);
                            const uint32_t locRelOff = loc.span.offset - bodyStart;
                            const uint64_t dist =
                                (locRelOff >= lexRelOff) ? (locRelOff - lexRelOff) : (lexRelOff - locRelOff);
                            if (bestTy == kErrorType || (paramMatch && !bestParamMatch)
                                || (paramMatch == bestParamMatch && dist < bestDist)) {
                                bestTy = loc.type;
                                bestParamMatch = paramMatch;
                                bestDist = dist;
                            }
                        }
                    }
                    if (bestTy != kErrorType) {
                        outDoc = lastGoodDoc.get();
                        return bestTy;
                    }
                }
            }
            return kErrorType;
        };

        auto lookupLexLocalTypeText = [&](std::string_view varName) -> std::string_view {
            if (const LexLocal* loc = findLexLocal(varName); loc != nullptr) {
                return loc->typeText;
            }
            return {};
        };

        auto findModuleConstType = [&](std::string_view name, const AnalyzedDoc*& outDoc) -> TypeId {
            if (semaDoc == nullptr) {
                return kErrorType;
            }
            for (const auto& ci : semaDoc->sema.consts) {
                if (ci.moduleId == semaDoc->targetModuleId && ci.name != kInvalidSym
                    && semaDoc->strings.view(ci.name) == name && ci.type != kErrorType) {
                    outDoc = semaDoc;
                    return ci.type;
                }
            }
            return kErrorType;
        };

        auto parseTupleIndex = [](std::string_view seg) -> std::optional<size_t> {
            if (seg.empty() || seg.size() > 7U) {
                return std::nullopt;
            }
            size_t val = 0U;
            for (char ch : seg) {
                if (ch < '0' || ch > '9') {
                    return std::nullopt;
                }
                val = val * 10U + static_cast<size_t>(ch - '0');
            }
            return val;
        };

        auto stepSemaIndex = [](const TypePool& tp, TypeId tid, uint32_t count) -> TypeId {
            TypeId cur = tid;
            for (uint32_t i = 0U; i < count && cur != kErrorType; ++i) {
                switch (tp.kindOf(cur)) {
                case TypeKind::Vec:
                    cur = tp.vecInfo(cur).elem;
                    break;
                case TypeKind::TempVec:
                    cur = tp.tempVecInfo(cur).elem;
                    break;
                case TypeKind::Array:
                    cur = tp.arrayInfo(cur).elem;
                    break;
                case TypeKind::ViewSlice:
                    cur = tp.viewSliceInfo(cur).elem;
                    break;
                case TypeKind::SimdVec:
                    cur = tp.simdVecInfo(cur).elem;
                    break;
                case TypeKind::Str:
                    cur = kU8Type;
                    break;
                default:
                    return kErrorType;
                }
            }
            return cur;
        };

        auto stepSemaField = [&](const AnalyzedDoc& doc, TypeId curTy, std::string_view fieldSeg) -> TypeId {
            if (curTy == kErrorType) {
                return kErrorType;
            }
            const TypeKind ctk = doc.sema.types.kindOf(curTy);
            if (ctk == TypeKind::Struct) {
                for (const auto& f : doc.sema.types.structInfo(curTy).fields) {
                    if (doc.strings.view(f.name) == fieldSeg) {
                        return f.type;
                    }
                }
            } else if (ctk == TypeKind::TableRow) {
                const TypeId tblTy = doc.sema.types.tableRowTarget(curTy);
                if (tblTy != kErrorType && doc.sema.types.kindOf(tblTy) == TypeKind::Table) {
                    for (const auto& col : doc.sema.types.tableInfo(tblTy).cols) {
                        if (doc.strings.view(col.name) == fieldSeg) {
                            return col.type;
                        }
                    }
                }
            } else if (ctk == TypeKind::Tuple) {
                if (const auto tidx = parseTupleIndex(fieldSeg); tidx.has_value()) {
                    const auto& elems = doc.sema.types.tupleInfo(curTy).elems;
                    if (*tidx < elems.size()) {
                        return elems[*tidx];
                    }
                }
            }
            return kErrorType;
        };

        auto trimAscii = [](std::string_view sv) -> std::string_view {
            while (!sv.empty()
                   && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
                sv.remove_prefix(1U);
            }
            while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
                sv.remove_suffix(1U);
            }
            return sv;
        };

        auto findTopLevelDelim = [](std::string_view sv, char delim) -> size_t {
            int bdepth = 0;
            int pdepth = 0;
            for (size_t i = 0U; i < sv.size(); ++i) {
                const char ch = sv[i];
                if (ch == '[') {
                    ++bdepth;
                } else if (ch == ']') {
                    if (bdepth > 0) {
                        --bdepth;
                    }
                } else if (ch == '(') {
                    ++pdepth;
                } else if (ch == ')') {
                    if (pdepth > 0) {
                        --pdepth;
                    }
                } else if (ch == delim && bdepth == 0 && pdepth == 0) {
                    return i;
                }
            }
            return sv.size();
        };

        auto stripLeadingViewQualifiers = [&](std::string_view raw) -> std::string_view {
            std::string_view t = trimAscii(raw);
            if (t.starts_with("view") && t.size() > 4U && (t[4] == ' ' || t[4] == '\t' || t[4] == '(' || t[4] == '[')) {
                std::string_view rest = trimAscii(t.substr(4U));
                if (!rest.empty() && rest.front() == '(') {
                    int pdepth = 0;
                    size_t closeAt = rest.size();
                    for (size_t pi = 0U; pi < rest.size(); ++pi) {
                        if (rest[pi] == '(') {
                            ++pdepth;
                        } else if (rest[pi] == ')') {
                            --pdepth;
                            if (pdepth == 0) {
                                closeAt = pi;
                                break;
                            }
                        }
                    }
                    if (closeAt < rest.size()) {
                        rest = trimAscii(rest.substr(closeAt + 1U));
                    }
                }
                if (rest.starts_with("mut") && rest.size() > 3U
                    && (rest[3] == ' ' || rest[3] == '\t' || rest[3] == '[')) {
                    rest = trimAscii(rest.substr(3U));
                }
                t = rest;
            }
            return t;
        };

        auto stepLexTypeIndex = [&](std::string_view rawType) -> std::string {
            const std::string_view t = stripLeadingViewQualifiers(rawType);
            if (t.empty()) {
                return {};
            }
            if (t.size() >= 2U && t.front() == '[' && t.back() == ']') {
                const std::string_view inner = trimAscii(t.substr(1U, t.size() - 2U));
                const size_t semi = findTopLevelDelim(inner, ';');
                if (semi < inner.size()) {
                    return std::string(trimAscii(inner.substr(0U, semi)));
                }
                return std::string(inner);
            }
            if (t.back() == ']' && (t.starts_with("Vec[") || t.starts_with("TempVec[") || t.starts_with("FixedVec["))) {
                const size_t lb = t.find('[');
                if (lb != std::string_view::npos && lb + 1U < t.size() - 1U) {
                    const std::string_view inner = trimAscii(t.substr(lb + 1U, (t.size() - 1U) - (lb + 1U)));
                    const size_t comma = findTopLevelDelim(inner, ',');
                    if (comma < inner.size()) {
                        return std::string(trimAscii(inner.substr(0U, comma)));
                    }
                    return std::string(inner);
                }
            }
            if (t == "Str" || t == "str") {
                return "u8";
            }
            if (t == "f32x2" || t == "f32x3" || t == "f32x4") {
                return "f32";
            }
            if (t == "f64x2") {
                return "f64";
            }
            if (t == "i32x2" || t == "i32x3" || t == "i32x4") {
                return "i32";
            }
            if (t == "u32x2" || t == "u32x3" || t == "u32x4") {
                return "u32";
            }
            if (t == "boolx2" || t == "boolx3" || t == "boolx4") {
                return "bool";
            }
            if (t == "mat2") {
                return "f32x2";
            }
            if (t == "mat3") {
                return "f32x3";
            }
            if (t == "mat4") {
                return "f32x4";
            }
            if (t == "u8x16") {
                return "u8";
            }
            if (t == "i8x16") {
                return "i8";
            }
            if (t == "i16x8") {
                return "i16";
            }
            if (t == "u16x8") {
                return "u16";
            }
            return {};
        };

        auto stepLexTypeIndexN = [&](std::string_view rawType, uint32_t count) -> std::string {
            std::string cur(rawType);
            for (uint32_t i = 0U; i < count && !cur.empty(); ++i) {
                cur = stepLexTypeIndex(cur);
            }
            return cur;
        };

        auto stepLexTupleIndex = [&](std::string_view rawType, size_t tidx) -> std::string {
            const std::string_view t = trimAscii(rawType);
            if (t.size() < 2U || t.front() != '(' || t.back() != ')') {
                return {};
            }
            const std::string_view inner = t.substr(1U, t.size() - 2U);
            int bdepth = 0;
            int pdepth = 0;
            size_t partStart = 0U;
            size_t partIdx = 0U;
            for (size_t i = 0U; i < inner.size(); ++i) {
                const char ch = inner[i];
                if (ch == '[') {
                    ++bdepth;
                } else if (ch == ']') {
                    if (bdepth > 0) {
                        --bdepth;
                    }
                } else if (ch == '(') {
                    ++pdepth;
                } else if (ch == ')') {
                    if (pdepth > 0) {
                        --pdepth;
                    }
                } else if (ch == ',' && bdepth == 0 && pdepth == 0) {
                    if (partIdx == tidx) {
                        return std::string(trimAscii(inner.substr(partStart, i - partStart)));
                    }
                    ++partIdx;
                    partStart = i + 1U;
                }
            }
            if (partIdx == tidx) {
                return std::string(trimAscii(inner.substr(partStart)));
            }
            return {};
        };

        auto stepAstFieldType = [&](const AnalyzedDoc& doc, std::string_view ownerTy, std::optional<uint32_t> curMod,
                                    std::optional<FileId> curFile, std::string_view fieldName) -> SteppedAstField {
            const ResolvedLexOwner owner = resolveLexOwner(doc, ownerTy, curMod, curFile);
            if (!owner.valid) {
                return {};
            }
            for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
                const NodeKind dk = doc.ast.kinds[nid];
                if ((dk != NodeKind::StructDecl && dk != NodeKind::TableDecl) || doc.ast.names[nid] == kInvalidSym) {
                    continue;
                }
                if (owner.fileId.has_value() && doc.ast.spans[nid].file != *owner.fileId) {
                    continue;
                }
                if (doc.strings.view(doc.ast.names[nid]) != owner.typeName) {
                    continue;
                }
                const uint32_t cs = doc.ast.a[nid];
                const uint32_t cc = doc.ast.b[nid];
                const NodeKind wantChild = (dk == NodeKind::StructDecl) ? NodeKind::FieldDecl : NodeKind::ColDecl;
                for (uint32_t i = 0; i < cc; ++i) {
                    const uint64_t idx = static_cast<uint64_t>(cs) + static_cast<uint64_t>(i);
                    if (idx >= doc.ast.listPool.size()) {
                        break;
                    }
                    const NodeId fd = doc.ast.listPool[static_cast<size_t>(idx)];
                    if (fd < doc.ast.kinds.size() && doc.ast.kinds[fd] == wantChild && doc.ast.names[fd] != kInvalidSym
                        && doc.strings.view(doc.ast.names[fd]) == fieldName) {
                        return SteppedAstField{formatAstType(doc.ast, doc.strings, doc.ast.a[fd]), owner.modId,
                                               owner.fileId};
                    }
                }
            }
            return {};
        };

        auto stepSemaValueChain = [&](const AnalyzedDoc& doc, TypeId startTy, size_t startSi) {
            TypeId curTy = startTy;
            size_t si = startSi;
            while (si < cursorCtx.dotChain.size() && curTy != kErrorType) {
                const std::string& fieldSeg = cursorCtx.dotChain[si].name;
                const uint32_t fieldIdx = cursorCtx.dotChain[si].indexCount;
                if (doc.sema.types.kindOf(curTy) == TypeKind::Table && fieldSeg == "col" && fieldIdx == 0U) {
                    if (si + 1U == cursorCtx.dotChain.size()) {
                        for (const auto& col : doc.sema.types.tableInfo(curTy).cols) {
                            addItem(std::string(doc.strings.view(col.name)), 5 /* Field */,
                                    doc.sema.types.format(col.type, doc.strings));
                        }
                        return;
                    }
                    const std::string& colSeg = cursorCtx.dotChain[si + 1U].name;
                    const uint32_t colIdx = cursorCtx.dotChain[si + 1U].indexCount;
                    TypeId nextTy = kErrorType;
                    if (colIdx >= 1U) {
                        for (const auto& col : doc.sema.types.tableInfo(curTy).cols) {
                            if (doc.strings.view(col.name) == colSeg) {
                                nextTy = stepSemaIndex(doc.sema.types, col.type, colIdx - 1U);
                                break;
                            }
                        }
                    }
                    curTy = nextTy;
                    si += 2U;
                    continue;
                }
                curTy = stepSemaField(doc, curTy, fieldSeg);
                if (curTy != kErrorType && fieldIdx > 0U) {
                    curTy = stepSemaIndex(doc.sema.types, curTy, fieldIdx);
                }
                ++si;
            }
            if (curTy != kErrorType) {
                addMembersForSemaType(doc, curTy, /*isValueReceiver=*/true, addItem);
            }
        };

        if (cursorCtx.hasAtAttr) {
            static constexpr struct
            {
                const char* label;
                const char* detail;
            } kAttrs[] = {
                {"spec_const", "@spec_const(id = N)"},
                {"compute", "@compute(wg = (x, y, z))"},
                {"vertex", "@vertex"},
                {"fragment", "@fragment"},
                {"binding", "@binding(set = S, binding = B)"},
                {"location", "@location(N)"},
                {"builtin", "@builtin(name)"},
                {"index", "@index(0 | 1)"},
                {"format", "@format(rgba8 | rgba32f | ...)"},
                {"readonly", "@readonly"},
                {"writeonly", "@writeonly"},
                {"workgroup", "@workgroup"},
                {"early_fragment_tests", "@early_fragment_tests"},
                {"depth", "@depth(greater | less | unchanged)"},
                {"spirv_ext", "@spirv_ext(\"SPV_...\")"},
                {"spirv_cap", "@spirv_cap(Capability)"},
                {"interp", "@interp(flat | noperspective | centroid | sample)"},
                {"flat_interp", "@flat_interp"},
                {"flat", "@flat"},
                {"layout", "@layout(std140 | std430)"},
                {"packed", "@packed"},
                {"align", "@align(N)"},
                {"extern", "@extern(\"C\")"},
                {"export", "@export"},
                {"target", "@target(...)"},
                {"tailcall", "@tailcall"},
                {"cold", "@cold"},
                {"opt", "@opt(...)"},
                {"no_drop_alloc", "@no_drop_alloc"},
            };
            for (const auto& a : kAttrs) {
                addItem(a.label, 14 /* Keyword */, a.detail);
            }
        } else if (cursorCtx.hasDotReceiver || !cursorCtx.dotChain.empty()) {
            if (!cursorCtx.dotChain.empty()) {
                const std::string& seg0 = cursorCtx.dotChain[0].name;
                const uint32_t seg0Idx = cursorCtx.dotChain[0].indexCount;
                if (cursorCtx.dotChain.size() >= 2U || seg0Idx > 0U) {
                    // 1. Imported module type or capability members (`alias.Type.<member>`).
                    bool matchedImportType = false;
                    if (cursorCtx.dotChain.size() == 2U && seg0Idx == 0U && cursorCtx.dotChain[1].indexCount == 0U
                        && semaDoc != nullptr && semaDoc->targetModuleId < semaDoc->program.modules.size()
                        && findLexLocal(seg0) == nullptr) {
                        const std::string& seg1 = cursorCtx.dotChain[1].name;
                        const auto& curMod = semaDoc->program.modules[semaDoc->targetModuleId];
                        for (const auto& imp : curMod.imports) {
                            if (semaDoc->strings.view(imp.alias) == seg0) {
                                matchedImportType = true;
                                const uint32_t tgtMod = imp.targetModuleId;
                                bool matchedType = false;
                                for (TypeId tid : semaDoc->sema.types.allStructTypes()) {
                                    const auto& si = semaDoc->sema.types.structInfo(tid);
                                    if (si.moduleId == tgtMod && si.isPub && !si.isGenericInst
                                        && semaDoc->strings.view(si.name) == seg1) {
                                        addMembersForSemaType(*semaDoc, tid, /*isValueReceiver=*/false, addItem);
                                        matchedType = true;
                                    }
                                }
                                for (TypeId tid : semaDoc->sema.types.allEnumTypes()) {
                                    const auto& ei = semaDoc->sema.types.enumInfo(tid);
                                    if (ei.moduleId == tgtMod && ei.isPub && !ei.isGenericInst
                                        && semaDoc->strings.view(ei.name) == seg1) {
                                        addMembersForSemaType(*semaDoc, tid, /*isValueReceiver=*/false, addItem);
                                        matchedType = true;
                                    }
                                }
                                for (TypeId tid : semaDoc->sema.types.allTableTypes()) {
                                    const auto& ti = semaDoc->sema.types.tableInfo(tid);
                                    if (ti.moduleId == tgtMod && ti.isPub && semaDoc->strings.view(ti.name) == seg1) {
                                        addMembersForSemaType(*semaDoc, tid, /*isValueReceiver=*/false, addItem);
                                        matchedType = true;
                                    }
                                }
                                for (TypeId tid : semaDoc->sema.types.allDistinctTypes()) {
                                    const auto& di = semaDoc->sema.types.distinctInfo(tid);
                                    if (di.moduleId == tgtMod && di.isPub && !di.isGenericInst
                                        && semaDoc->strings.view(di.name) == seg1) {
                                        addMembersForSemaType(*semaDoc, tid, /*isValueReceiver=*/false, addItem);
                                        matchedType = true;
                                    }
                                }
                                for (const auto& ta : semaDoc->sema.typeAliases) {
                                    if (ta.moduleId == tgtMod && ta.isPub && semaDoc->strings.view(ta.name) == seg1
                                        && ta.target != kErrorType) {
                                        addMembersForSemaType(*semaDoc, ta.target, /*isValueReceiver=*/false, addItem);
                                        matchedType = true;
                                    }
                                }
                                for (const auto& cap : semaDoc->sema.caps) {
                                    if (cap.moduleId == tgtMod && cap.isPub && cap.nameStr == seg1) {
                                        for (const auto& cm : cap.methods) {
                                            addItem(cm.nameStr, 2 /* Method */, "cap method");
                                        }
                                        matchedType = true;
                                    }
                                }
                                if (!matchedType && tgtMod < semaDoc->program.modules.size()) {
                                    const FileId tgtFile = semaDoc->program.modules[tgtMod].fileId;
                                    const bool needPub = (tgtMod != semaDoc->targetModuleId);
                                    addAstStructOrTableOrEnumMembers(*semaDoc, seg1, /*isValueReceiver=*/false, tgtFile,
                                                                     needPub, addItem);
                                    addImplMethodsForType(*semaDoc, seg1, tgtMod, addItem);
                                }
                            }
                        }
                    }

                    // 2. Nested, table `.col`, or indexed value field chains.
                    if (!matchedImportType) {
                        const AnalyzedDoc* locDoc = nullptr;
                        TypeId curTy = lookupSemaLocalType(seg0, locDoc);
                        if (curTy == kErrorType) {
                            curTy = findModuleConstType(seg0, locDoc);
                        }
                        if (locDoc != nullptr && curTy != kErrorType) {
                            if (seg0Idx > 0U) {
                                curTy = stepSemaIndex(locDoc->sema.types, curTy, seg0Idx);
                            }
                            if (curTy != kErrorType) {
                                stepSemaValueChain(*locDoc, curTy, 1U);
                            }
                        } else if (astDoc != nullptr) {
                            std::string curTyTxt(lookupLexLocalTypeText(seg0));
                            std::optional<uint32_t> curOwnerMod =
                                (astDoc->targetModuleId < astDoc->program.modules.size())
                                ? std::optional<uint32_t>(astDoc->targetModuleId)
                                : std::nullopt;
                            std::optional<FileId> curOwnerFile = (astDoc->targetFileId != kInvalidFile)
                                ? std::optional<FileId>(astDoc->targetFileId)
                                : std::nullopt;
                            if (seg0Idx > 0U && !curTyTxt.empty()) {
                                curTyTxt = stepLexTypeIndexN(curTyTxt, seg0Idx);
                            }
                            bool upgraded = false;
                            if (astDoc->hasSema && !curTyTxt.empty()) {
                                const TypeId semaTid = resolveLexSemaType(*astDoc, curTyTxt, curOwnerMod, curOwnerFile);
                                if (semaTid != kErrorType) {
                                    stepSemaValueChain(*astDoc, semaTid, 1U);
                                    upgraded = true;
                                }
                            }
                            if (!upgraded) {
                                size_t si = 1U;
                                while (si < cursorCtx.dotChain.size() && !curTyTxt.empty()) {
                                    const std::string& fieldSeg = cursorCtx.dotChain[si].name;
                                    const uint32_t fieldIdx = cursorCtx.dotChain[si].indexCount;
                                    if (fieldSeg == "col" && fieldIdx == 0U
                                        && isAstTableType(*astDoc, curTyTxt, curOwnerMod, curOwnerFile)) {
                                        if (si + 1U == cursorCtx.dotChain.size()) {
                                            addAstTableColumns(*astDoc, curTyTxt, curOwnerMod, curOwnerFile, addItem);
                                            curTyTxt.clear();
                                            break;
                                        }
                                        const std::string& colSeg = cursorCtx.dotChain[si + 1U].name;
                                        const uint32_t colIdx = cursorCtx.dotChain[si + 1U].indexCount;
                                        if (colIdx >= 1U) {
                                            const SteppedAstField stepped =
                                                stepAstFieldType(*astDoc, curTyTxt, curOwnerMod, curOwnerFile, colSeg);
                                            curTyTxt = stepLexTypeIndexN(stepped.typeText, colIdx - 1U);
                                            curOwnerMod = stepped.ownerMod;
                                            curOwnerFile = stepped.ownerFile;
                                        } else {
                                            curTyTxt.clear();
                                        }
                                        si += 2U;
                                        continue;
                                    }
                                    std::string nextTxt;
                                    if (const auto tidx = parseTupleIndex(fieldSeg); tidx.has_value()) {
                                        nextTxt = stepLexTupleIndex(curTyTxt, *tidx);
                                    } else {
                                        const SteppedAstField stepped =
                                            stepAstFieldType(*astDoc, curTyTxt, curOwnerMod, curOwnerFile, fieldSeg);
                                        nextTxt = stepped.typeText;
                                        curOwnerMod = stepped.ownerMod;
                                        curOwnerFile = stepped.ownerFile;
                                    }
                                    if (!nextTxt.empty() && fieldIdx > 0U) {
                                        nextTxt = stepLexTypeIndexN(nextTxt, fieldIdx);
                                    }
                                    curTyTxt = std::move(nextTxt);
                                    ++si;
                                }
                                if (!curTyTxt.empty()) {
                                    addMembersForLexTypeText(astDoc, curTyTxt, curOwnerMod, curOwnerFile, addItem);
                                }
                            }
                        }
                    }
                } else {
                    const std::string& dotBase = seg0;

                    // 1. Local variable receiver (`pos.`, `tbl.`, `v4.`).
                    bool resolvedReceiver = false;
                    {
                        const AnalyzedDoc* locDoc = nullptr;
                        const TypeId locTy = lookupSemaLocalType(dotBase, locDoc);
                        if (locDoc != nullptr && locTy != kErrorType) {
                            addMembersForSemaType(*locDoc, locTy, /*isValueReceiver=*/true, addItem);
                            resolvedReceiver = true;
                        } else if (const LexLocal* lexLoc = findLexLocal(dotBase); lexLoc != nullptr) {
                            if (!lexLoc->typeText.empty()) {
                                const std::optional<uint32_t> curModOpt =
                                    (astDoc != nullptr && astDoc->targetModuleId < astDoc->program.modules.size())
                                    ? std::optional<uint32_t>(astDoc->targetModuleId)
                                    : std::nullopt;
                                const std::optional<FileId> curFileOpt =
                                    (astDoc != nullptr && astDoc->targetFileId != kInvalidFile)
                                    ? std::optional<FileId>(astDoc->targetFileId)
                                    : std::nullopt;
                                addMembersForLexTypeText(astDoc, lexLoc->typeText, curModOpt, curFileOpt, addItem);
                            }
                            resolvedReceiver = true;
                        }
                    }

                    // 2. Module const receiver (`CONST.`).
                    if (!resolvedReceiver) {
                        const AnalyzedDoc* constDoc = nullptr;
                        const TypeId constTy = findModuleConstType(dotBase, constDoc);
                        if (constDoc != nullptr && constTy != kErrorType) {
                            addMembersForSemaType(*constDoc, constTy, /*isValueReceiver=*/true, addItem);
                            resolvedReceiver = true;
                        }
                    }

                    // 3. Imported module alias members (`alias.<item>`).
                    if (!resolvedReceiver && semaDoc != nullptr
                        && semaDoc->targetModuleId < semaDoc->program.modules.size()) {
                        const auto& curMod = semaDoc->program.modules[semaDoc->targetModuleId];
                        for (const auto& imp : curMod.imports) {
                            if (semaDoc->strings.view(imp.alias) == dotBase) {
                                resolvedReceiver = true;
                                const uint32_t tgtMod = imp.targetModuleId;
                                for (const auto& fn : semaDoc->sema.fns) {
                                    if (fn.moduleId == tgtMod && fn.isPub && !fn.isGenericInst && !fn.isImplMethod) {
                                        addItem(std::string(semaDoc->strings.view(fn.name)), 3 /* Function */,
                                                formatFnSig(fn, semaDoc->sema, semaDoc->strings));
                                    }
                                }
                                for (const auto& ci : semaDoc->sema.consts) {
                                    if (ci.moduleId == tgtMod && ci.isPub) {
                                        addItem(std::string(semaDoc->strings.view(ci.name)), 21 /* Constant */,
                                                semaDoc->sema.types.format(ci.type, semaDoc->strings));
                                    }
                                }
                                for (TypeId tid : semaDoc->sema.types.allStructTypes()) {
                                    const auto& si = semaDoc->sema.types.structInfo(tid);
                                    if (si.moduleId == tgtMod && si.isPub && !si.isGenericInst) {
                                        addItem(std::string(semaDoc->strings.view(si.name)), 22 /* Struct */, "struct");
                                    }
                                }
                                for (TypeId tid : semaDoc->sema.types.allEnumTypes()) {
                                    const auto& ei = semaDoc->sema.types.enumInfo(tid);
                                    if (ei.moduleId == tgtMod && ei.isPub && !ei.isGenericInst) {
                                        addItem(std::string(semaDoc->strings.view(ei.name)), 13 /* Enum */, "enum");
                                    }
                                }
                                for (TypeId tid : semaDoc->sema.types.allTableTypes()) {
                                    const auto& ti = semaDoc->sema.types.tableInfo(tid);
                                    if (ti.moduleId == tgtMod && ti.isPub) {
                                        addItem(std::string(semaDoc->strings.view(ti.name)), 22 /* Struct */, "table");
                                    }
                                }
                                for (TypeId tid : semaDoc->sema.types.allDistinctTypes()) {
                                    const auto& di = semaDoc->sema.types.distinctInfo(tid);
                                    if (di.moduleId == tgtMod && di.isPub && !di.isGenericInst) {
                                        addItem(std::string(semaDoc->strings.view(di.name)), 25 /* TypeParameter */,
                                                "distinct");
                                    }
                                }
                                for (const auto& ta : semaDoc->sema.typeAliases) {
                                    if (ta.moduleId == tgtMod && ta.isPub && ta.name != kInvalidSym) {
                                        addItem(std::string(semaDoc->strings.view(ta.name)), 25 /* TypeParameter */,
                                                "type");
                                    }
                                }
                                for (const auto& cap : semaDoc->sema.caps) {
                                    if (!cap.isBuiltin && cap.moduleId == tgtMod && cap.isPub) {
                                        addItem(cap.nameStr, 8 /* Interface */, "cap");
                                    }
                                }
                            }
                        }
                    }

                    // 4. Built-in type and namespace methods (`Vec.`, `Slice.`, `String.`, `Sys.`, `f32x4.`).
                    if (!resolvedReceiver) {
                        const auto builtinList = builtinNamespaceMembers(dotBase);
                        if (!builtinList.empty()) {
                            addBuiltinList(builtinList);
                        }
                        if (astDoc != nullptr
                            && (dotBase == "Str" || dotBase == "str" || dotBase == "String" || dotBase == "Vec"
                                || dotBase == "Option" || isBuiltinIntName(dotBase) || dotBase == "f32"
                                || dotBase == "f64" || dotBase == "bool")) {
                            addImplMethodsForType(*astDoc, dotBase, std::nullopt, addItem);
                        }
                    }

                    // 5. User and stdlib type static methods and `impl` methods (`Point.`, `Result.`, `Self.`).
                    if (!resolvedReceiver && astDoc != nullptr) {
                        const std::string_view resolvedTypeName =
                            (dotBase == "Self" && !lexScope.enclosingImplTarget.empty())
                            ? std::string_view(lexScope.enclosingImplTarget)
                            : std::string_view(dotBase);

                        bool foundSemaType = false;
                        if (semaDoc != nullptr) {
                            for (TypeId tid : semaDoc->sema.types.allStructTypes()) {
                                const auto& si = semaDoc->sema.types.structInfo(tid);
                                if (si.moduleId == semaDoc->targetModuleId && !si.isGenericInst
                                    && semaDoc->strings.view(si.name) == resolvedTypeName) {
                                    addMembersForSemaType(*semaDoc, tid, /*isValueReceiver=*/false, addItem);
                                    foundSemaType = true;
                                }
                            }
                            for (TypeId tid : semaDoc->sema.types.allEnumTypes()) {
                                const auto& ei = semaDoc->sema.types.enumInfo(tid);
                                if (ei.moduleId == semaDoc->targetModuleId && !ei.isGenericInst
                                    && semaDoc->strings.view(ei.name) == resolvedTypeName) {
                                    addMembersForSemaType(*semaDoc, tid, /*isValueReceiver=*/false, addItem);
                                    foundSemaType = true;
                                }
                            }
                            for (TypeId tid : semaDoc->sema.types.allTableTypes()) {
                                const auto& ti = semaDoc->sema.types.tableInfo(tid);
                                if (ti.moduleId == semaDoc->targetModuleId
                                    && semaDoc->strings.view(ti.name) == resolvedTypeName) {
                                    addMembersForSemaType(*semaDoc, tid, /*isValueReceiver=*/false, addItem);
                                    foundSemaType = true;
                                }
                            }
                            for (TypeId tid : semaDoc->sema.types.allDistinctTypes()) {
                                const auto& di = semaDoc->sema.types.distinctInfo(tid);
                                if (di.moduleId == semaDoc->targetModuleId && !di.isGenericInst
                                    && semaDoc->strings.view(di.name) == resolvedTypeName) {
                                    addMembersForSemaType(*semaDoc, tid, /*isValueReceiver=*/false, addItem);
                                    foundSemaType = true;
                                }
                            }
                            for (const auto& ta : semaDoc->sema.typeAliases) {
                                if (ta.moduleId == semaDoc->targetModuleId
                                    && semaDoc->strings.view(ta.name) == resolvedTypeName && ta.target != kErrorType) {
                                    addMembersForSemaType(*semaDoc, ta.target, /*isValueReceiver=*/false, addItem);
                                    foundSemaType = true;
                                }
                            }
                            for (const auto& cap : semaDoc->sema.caps) {
                                if ((cap.isBuiltin || cap.moduleId == semaDoc->targetModuleId)
                                    && cap.nameStr == resolvedTypeName) {
                                    for (const auto& cm : cap.methods) {
                                        addItem(cm.nameStr, 2 /* Method */, "cap method");
                                    }
                                    foundSemaType = true;
                                }
                            }
                        }
                        if (!foundSemaType) {
                            const std::optional<FileId> curFile = (astDoc->targetFileId != kInvalidFile)
                                ? std::optional<FileId>(astDoc->targetFileId)
                                : std::nullopt;
                            const std::optional<uint32_t> curModOpt =
                                (astDoc->hasSema) ? std::optional<uint32_t>(astDoc->targetModuleId) : std::nullopt;
                            addAstStructOrTableOrEnumMembers(*astDoc, resolvedTypeName, /*isValueReceiver=*/false,
                                                             curFile,
                                                             /*requirePub=*/false, addItem);
                            addImplMethodsForType(*astDoc, resolvedTypeName, curModOpt, addItem);
                        }
                    }
                }
            }
        } else {
            // 1. In-scope locals from the current buffer's Sema, filtered by closed brace ranges.
            if (curDoc && curDoc->hasSema) {
                const auto enclosingBody = findEnclosingBodySpan(*curDoc, cursorCtx.offset);
                if (enclosingBody.has_value()) {
                    const uint32_t bodyStart = enclosingBody->offset;
                    const uint32_t bodyEnd = enclosingBody->offset + enclosingBody->length;
                    for (size_t li = 1U; li < curDoc->sema.locals.size(); ++li) {
                        const auto& loc = curDoc->sema.locals[li];
                        if (curDocCatchLocals.contains(static_cast<uint32_t>(li))
                            && cursorCtx.offset > loc.span.offset + loc.span.length) {
                            continue;
                        }
                        if (loc.span.file == curDoc->targetFileId && loc.span.offset >= bodyStart
                            && loc.span.offset <= bodyEnd && loc.span.offset < cursorCtx.prefixStart
                            && loc.span.offset < lexScope.pendingLetStartOffset
                            && !isOffsetInClosedBraceRange(loc.span.offset, lexScope.closedBraceRanges)
                            && loc.name != kInvalidSym) {
                            addItem(std::string(curDoc->strings.view(loc.name)), 6 /* Variable */,
                                    curDoc->sema.types.format(loc.type, curDoc->strings));
                        }
                    }
                }
            }

            // 2. Lexical scope locals for unfinished lines, never-clean buffers, and deferred edits.
            if (lexScope.inFunction) {
                for (const auto& loc : lexScope.locals) {
                    std::string detail = loc.typeText;
                    if (detail.empty()) {
                        const AnalyzedDoc* locDoc = nullptr;
                        const TypeId tid = lookupSemaLocalType(loc.name, locDoc);
                        if (locDoc != nullptr && tid != kErrorType) {
                            detail = locDoc->sema.types.format(tid, locDoc->strings);
                        }
                    }
                    addItem(loc.name, 6 /* Variable */, std::move(detail));
                }
            }

            // 3. Current module declarations from Sema.
            if (semaDoc != nullptr && semaDoc->targetModuleId < semaDoc->program.modules.size()) {
                const auto& curMod = semaDoc->program.modules[semaDoc->targetModuleId];
                for (const auto& imp : curMod.imports) {
                    if (imp.alias != kInvalidSym && imp.targetModuleId < semaDoc->program.modules.size()) {
                        addItem(std::string(semaDoc->strings.view(imp.alias)), 9 /* Module */,
                                "module " + semaDoc->program.modules[imp.targetModuleId].pathStr);
                    }
                }
                for (const auto& fn : semaDoc->sema.fns) {
                    if (fn.moduleId == semaDoc->targetModuleId && !fn.isGenericInst && !fn.isImplMethod
                        && fn.name != kInvalidSym) {
                        addItem(std::string(semaDoc->strings.view(fn.name)), 3 /* Function */,
                                formatFnSig(fn, semaDoc->sema, semaDoc->strings));
                    }
                }
                for (const auto& ci : semaDoc->sema.consts) {
                    if (ci.moduleId == semaDoc->targetModuleId && ci.name != kInvalidSym) {
                        addItem(std::string(semaDoc->strings.view(ci.name)), 21 /* Constant */,
                                semaDoc->sema.types.format(ci.type, semaDoc->strings));
                    }
                }
                for (TypeId tid : semaDoc->sema.types.allStructTypes()) {
                    const auto& si = semaDoc->sema.types.structInfo(tid);
                    if (si.moduleId == semaDoc->targetModuleId && !si.isGenericInst && si.name != kInvalidSym) {
                        addItem(std::string(semaDoc->strings.view(si.name)), 22 /* Struct */, "struct");
                    }
                }
                for (TypeId tid : semaDoc->sema.types.allEnumTypes()) {
                    const auto& ei = semaDoc->sema.types.enumInfo(tid);
                    if (ei.moduleId == semaDoc->targetModuleId && !ei.isGenericInst && ei.name != kInvalidSym) {
                        addItem(std::string(semaDoc->strings.view(ei.name)), 13 /* Enum */, "enum");
                    }
                }
                for (TypeId tid : semaDoc->sema.types.allTableTypes()) {
                    const auto& ti = semaDoc->sema.types.tableInfo(tid);
                    if (ti.moduleId == semaDoc->targetModuleId && ti.name != kInvalidSym) {
                        addItem(std::string(semaDoc->strings.view(ti.name)), 22 /* Struct */, "table");
                    }
                }
                for (TypeId tid : semaDoc->sema.types.allDistinctTypes()) {
                    const auto& di = semaDoc->sema.types.distinctInfo(tid);
                    if (di.moduleId == semaDoc->targetModuleId && !di.isGenericInst && di.name != kInvalidSym) {
                        addItem(std::string(semaDoc->strings.view(di.name)), 25 /* TypeParameter */, "distinct");
                    }
                }
                for (const auto& ta : semaDoc->sema.typeAliases) {
                    if (ta.moduleId == semaDoc->targetModuleId && ta.name != kInvalidSym) {
                        addItem(std::string(semaDoc->strings.view(ta.name)), 25 /* TypeParameter */, "type");
                    }
                }
                for (const auto& cap : semaDoc->sema.caps) {
                    if (cap.isBuiltin || cap.moduleId == semaDoc->targetModuleId) {
                        addItem(cap.nameStr, 8 /* Interface */, "cap");
                    }
                }
            } else if (astDoc != nullptr && astDoc->targetFileRoot != kInvalidNode
                       && astDoc->targetFileRoot < astDoc->ast.kinds.size()
                       && astDoc->ast.kinds[astDoc->targetFileRoot] == NodeKind::File) {
                // Fall back to top-level AST declarations when Sema is unavailable.
                const uint32_t s = astDoc->ast.a[astDoc->targetFileRoot];
                const uint32_t c = astDoc->ast.b[astDoc->targetFileRoot];
                for (uint32_t i = 0; i < c; ++i) {
                    const uint64_t pos = static_cast<uint64_t>(s) + static_cast<uint64_t>(i);
                    if (pos >= astDoc->ast.listPool.size()) {
                        break;
                    }
                    const NodeId decl = astDoc->ast.listPool[static_cast<size_t>(pos)];
                    if (decl >= astDoc->ast.kinds.size() || astDoc->ast.names[decl] == kInvalidSym) {
                        continue;
                    }
                    const NodeKind dk = astDoc->ast.kinds[decl];
                    if (dk == NodeKind::FnDecl) {
                        addItem(std::string(astDoc->strings.view(astDoc->ast.names[decl])), 3, "fn");
                    } else if (dk == NodeKind::StructDecl || dk == NodeKind::TableDecl) {
                        addItem(std::string(astDoc->strings.view(astDoc->ast.names[decl])), 22, "struct");
                    } else if (dk == NodeKind::EnumDecl) {
                        addItem(std::string(astDoc->strings.view(astDoc->ast.names[decl])), 13, "enum");
                    } else if (dk == NodeKind::ConstDecl) {
                        addItem(std::string(astDoc->strings.view(astDoc->ast.names[decl])), 21, "const");
                    }
                }
            }

            // 4. Built-in types, built-in functions, and canonical lexer keywords.
            static constexpr const char* kTypes[] = {
                "bool",
                "i8",
                "i16",
                "i32",
                "i64",
                "u8",
                "u16",
                "u32",
                "u64",
                "f32",
                "f64",
                "isize",
                "usize",
                "str",
                "Str",
                "CStr",
                "Option",
                "Vec",
                "Slice",
                "String",
                "TempVec",
                "TempStr",
                "BumpArena",
                "Table",
                "Id",
                "Atomic",
                "WeakLock",
                "CPtr",
                "CFn",
                "Scope",
                "Task",
                "Thread",
                "JoinHandle",
                "ArcBox",
                "WeakBox",
                "ErrorTrace",
                "Sys",
                "fmt",
                "io",
                "Shader",
                "Sampler2D",
                "Sampler2DArray",
                "Texture2D",
                "Sampler",
                "Sampler3D",
                "SamplerCube",
                "Sampler2DShadow",
                "StorageImage2D",
                "Uniform",
                "gpu",
                "f32x3",
                "i32x2",
                "i32x3",
                "u32x2",
                "u32x3",
                "boolx2",
                "boolx3",
                "boolx4",
                "mat2",
                "mat3",
                "mat4",
                "target",
                "TargetOs",
                "TargetArch",
                "f32x2",
                "f32x4",
                "f64x2",
                "i32x4",
                "u32x4",
                "u8x16",
                "i8x16",
                "i16x8",
                "u16x8",
            };
            for (const char* t : kTypes) {
                addItem(t, 25 /* TypeParameter */, "type");
            }
            static constexpr const char* kBuiltinFns[] = {
                "assert",   "static_assert", "size_of", "align_of", "offset_of",
                "abi_hash", "bitcast",       "div_or",  "rem_or",
            };
            for (const char* bf : kBuiltinFns) {
                addItem(bf, 3 /* Function */, "builtin");
            }
            for (std::string_view kw : allKeywords()) {
                addItem(std::string(kw), 14 /* Keyword */, "keyword");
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

    std::string handleCodeAction(const JsonValue* idVal, const JsonValue& params)
    {
        std::string uri;
        LspRange reqRange{};
        if (!extractTextDocUri(params, uri) || !extractRange(params, reqRange)) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: expected textDocument.uri and range");
        }
        const auto targetPath = decodeCanonicalUri(uri);
        if (!targetPath) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: invalid file URI");
        }

        // Respect optional `context.only` filter when present and non-empty.
        if (const JsonValue* ctx = params.find("context"); ctx != nullptr && ctx->kind == JsonValue::Kind::Object) {
            if (const JsonValue* only = ctx->find("only");
                only != nullptr && only->kind == JsonValue::Kind::Array && !only->arrVal.empty()) {
                bool allowsQuickfix = false;
                for (const auto& k : only->arrVal) {
                    if (k.kind == JsonValue::Kind::String && (k.strVal.empty() || k.strVal == "quickfix")) {
                        allowsQuickfix = true;
                        break;
                    }
                }
                if (!allowsQuickfix) {
                    return makeJsonRpcResult(idVal, "[]");
                }
            }
        }

        const std::shared_ptr<const AnalyzedDoc> docPtr = getOrAnalyzeDoc(uri, *targetPath, /*forceRefresh=*/false);
        if (!docPtr || !docPtr->hasSema || docPtr->targetFileId == kInvalidFile
            || docPtr->targetFileRoot == kInvalidNode) {
            return makeJsonRpcResult(idVal, "[]");
        }
        const AnalyzedDoc& doc = *docPtr;
        const SourceFile& sf = doc.sources.file(doc.targetFileId);

        struct ActionEntry
        {
            std::string title;
            uint32_t insertOff = 0;
            std::string newText;
            const Diagnostic* diag = nullptr;
            LspRange diagRange{};
        };

        auto isAsciiSpace = [](char ch) {
            return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r';
        };

        auto findFnInfo = [&](NodeId fnNode) -> const FnDeclInfo* {
            for (const auto& fn : doc.sema.fns) {
                if (fn.declNode == fnNode && !fn.isGenericInst) {
                    return &fn;
                }
            }
            return nullptr;
        };

        auto spanEndOff = [&](NodeId nid) -> uint32_t {
            if (nid == kInvalidNode || nid >= doc.ast.spans.size()) {
                return 0U;
            }
            const Span sp = doc.ast.spans[nid];
            return std::min<uint32_t>(sp.offset + sp.length, static_cast<uint32_t>(sf.content.size()));
        };

        std::vector<ActionEntry> actions;
        std::unordered_set<std::string> dedupKeys;

        for (const auto& d : doc.diags.diagnostics()) {
            if (d.span.file != doc.targetFileId) {
                continue;
            }
            if (d.code != "E_SEMA_MISSING_CAP" && d.code != "E_SEMA_UNHANDLED_ERROR"
                && d.code != "E_SEMA_FAIL_IN_INFALLIBLE") {
                continue;
            }
            const LspRange dRange = spanToRange(doc.sources, d.span);
            if (!rangesOverlap(reqRange, dRange)) {
                continue;
            }
            const NodeId fnNode = findEnclosingFnDecl(doc, d.span);
            if (fnNode == kInvalidNode) {
                continue;
            }
            const FnDeclInfo* fnInfo = findFnInfo(fnNode);
            if (fnInfo != nullptr && fnInfo->isKernel) {
                continue;
            }

            const NodeId retTy = doc.ast.c[fnNode];
            const NodeId body = doc.ast.d[fnNode];
            const uint32_t fnStart = doc.ast.spans[fnNode].offset;
            const uint32_t bodyStart = doc.ast.spans[body].offset;

            NodeId lastNeeds = kInvalidNode;
            NodeId lastNonRestNeeds = kInvalidNode;
            NodeId firstRestNeeds = kInvalidNode;
            NodeId lastNonRestFails = kInvalidNode;
            NodeId firstRestFails = kInvalidNode;
            std::unordered_set<std::string> existingNeedsText;
            std::unordered_set<std::string> existingFailsText;

            const uint32_t ps = doc.ast.a[fnNode];
            const uint32_t pc = doc.ast.b[fnNode];
            for (uint32_t i = 0; i < pc; ++i) {
                const uint64_t pos = static_cast<uint64_t>(ps) + static_cast<uint64_t>(i);
                if (pos >= doc.ast.listPool.size()) {
                    break;
                }
                const NodeId item = doc.ast.listPool[static_cast<size_t>(pos)];
                if (item == kInvalidNode || item >= doc.ast.kinds.size()) {
                    continue;
                }
                if (doc.ast.kinds[item] == NodeKind::NeedsItem) {
                    lastNeeds = item;
                    if ((doc.ast.flags[item] & kFlagRest) != 0U) {
                        if (firstRestNeeds == kInvalidNode) {
                            firstRestNeeds = item;
                        }
                    } else {
                        lastNonRestNeeds = item;
                        if (doc.ast.names[item] != kInvalidSym) {
                            existingNeedsText.emplace(doc.strings.view(doc.ast.names[item]));
                        }
                    }
                } else if (doc.ast.kinds[item] == NodeKind::FailsItem) {
                    if ((doc.ast.flags[item] & kFlagRest) != 0U) {
                        if (firstRestFails == kInvalidNode) {
                            firstRestFails = item;
                        }
                    } else {
                        lastNonRestFails = item;
                        existingFailsText.insert(formatAstType(doc.ast, doc.strings, doc.ast.a[item]));
                    }
                }
            }

            if (d.code == "E_SEMA_MISSING_CAP") {
                std::string rawCap;
                if (!extractQuotedAfter(d.message, "requires capability '", rawCap)) {
                    continue;
                }
                constexpr CapId kNoCap = std::numeric_limits<CapId>::max();
                CapId matchedCap = resolveCapFromCallAtSpan(doc, d.span, rawCap);
                if (matchedCap == kNoCap) {
                    for (CapId cid = 0; cid < doc.sema.caps.size() && cid < 8U; ++cid) {
                        if (doc.sema.caps[cid].nameStr == rawCap) {
                            matchedCap = cid;
                            break;
                        }
                    }
                }
                if (matchedCap == kNoCap) {
                    for (CapId cid = 8U; cid < doc.sema.caps.size(); ++cid) {
                        if (doc.sema.caps[cid].moduleId == doc.targetModuleId && doc.sema.caps[cid].nameStr == rawCap) {
                            matchedCap = cid;
                            break;
                        }
                    }
                }
                if (matchedCap == kNoCap) {
                    for (CapId cid = 8U; cid < doc.sema.caps.size(); ++cid) {
                        if (doc.sema.caps[cid].nameStr == rawCap) {
                            std::string alias;
                            if (findImportAliasForModule(doc, doc.sema.caps[cid].moduleId, alias)) {
                                matchedCap = cid;
                                break;
                            }
                        }
                    }
                }

                if (matchedCap == kNoCap) {
                    continue;
                }
                const bool isEntryMain = (doc.targetModuleId == doc.program.entryModuleId)
                    && (fnInfo == nullptr || !fnInfo->isImplMethod)
                    && (doc.ast.names[fnNode] != kInvalidSym && doc.strings.view(doc.ast.names[fnNode]) == "main");
                if (isEntryMain && (!doc.sema.caps[matchedCap].isBuiltin || matchedCap == 1U)) {
                    continue;
                }
                if (fnInfo != nullptr
                    && std::find(fnInfo->needsCaps.begin(), fnInfo->needsCaps.end(), matchedCap)
                        != fnInfo->needsCaps.end()) {
                    continue;
                }
                const auto capTextOpt = formatCapForTargetModule(doc, matchedCap);
                if (!capTextOpt || capTextOpt->empty() || existingNeedsText.contains(*capTextOpt)) {
                    continue;
                }
                const std::string& capText = *capTextOpt;
                const std::string key = std::to_string(fnNode) + ":needs:" + capText;
                if (!dedupKeys.insert(key).second) {
                    continue;
                }

                uint32_t insertOff = 0U;
                std::string newText;
                if (lastNonRestNeeds != kInvalidNode) {
                    insertOff = spanEndOff(lastNonRestNeeds);
                    newText = ", " + capText;
                } else if (firstRestNeeds != kInvalidNode) {
                    insertOff = doc.ast.spans[firstRestNeeds].offset;
                    newText = capText + ", ";
                } else {
                    insertOff =
                        (retTy != kInvalidNode) ? spanEndOff(retTy) : findFnCloseParenEnd(sf, fnStart, bodyStart);
                    newText = " needs " + capText;
                    if (insertOff < sf.content.size() && !isAsciiSpace(sf.content[insertOff])) {
                        newText.push_back(' ');
                    }
                }
                actions.push_back(ActionEntry{"Add `needs " + capText + "` to function signature", insertOff,
                                              std::move(newText), &d, dRange});
            } else {
                // E_SEMA_UNHANDLED_ERROR or E_SEMA_FAIL_IN_INFALLIBLE.
                if (isSpanInsideNestedLambda(doc, fnNode, d.span)) {
                    continue;
                }
                std::vector<TypeId> candidateErrs;
                for (NodeId nid = 1U; nid < doc.ast.kinds.size(); ++nid) {
                    if (doc.ast.spans[nid].file != doc.targetFileId) {
                        continue;
                    }
                    if (doc.ast.kinds[nid] == NodeKind::TryExpr && doc.ast.spans[nid].offset == d.span.offset
                        && doc.ast.spans[nid].length == d.span.length) {
                        const TypeId et = (nid < doc.sema.nodeTargets.size()) ? doc.sema.nodeTargets[nid] : kErrorType;
                        if (et != kErrorType && et != kNeverType) {
                            if (doc.sema.types.kindOf(et) == TypeKind::ErrorUnion) {
                                for (TypeId v : doc.sema.types.errorUnionInfo(et).variants) {
                                    candidateErrs.push_back(v);
                                }
                            } else {
                                candidateErrs.push_back(et);
                            }
                            if (!candidateErrs.empty()) {
                                break;
                            }
                        }
                    }
                    if (doc.ast.kinds[nid] == NodeKind::FailExpr) {
                        const NodeId valNode = doc.ast.a[nid];
                        const bool matchesFail =
                            (doc.ast.spans[nid].offset == d.span.offset && doc.ast.spans[nid].length == d.span.length);
                        const bool matchesVal = (valNode != kInvalidNode && valNode < doc.ast.spans.size()
                                                 && doc.ast.spans[valNode].offset == d.span.offset
                                                 && doc.ast.spans[valNode].length == d.span.length);
                        if (matchesFail || matchesVal) {
                            const TypeId et = (valNode != kInvalidNode && valNode < doc.sema.nodeTypes.size())
                                ? doc.sema.nodeTypes[valNode]
                                : kErrorType;
                            if (et != kErrorType && et != kNeverType) {
                                if (doc.sema.types.kindOf(et) == TypeKind::ErrorUnion) {
                                    for (TypeId v : doc.sema.types.errorUnionInfo(et).variants) {
                                        candidateErrs.push_back(v);
                                    }
                                } else {
                                    candidateErrs.push_back(et);
                                }
                                if (!candidateErrs.empty()) {
                                    break;
                                }
                            }
                        }
                    }
                }

                std::vector<std::string> errNames;
                bool unnameableErr = false;
                for (TypeId et : candidateErrs) {
                    if (!doc.sema.types.isAffine(et) || containsNonEscapingCstrOrClosure(doc.sema.types, et)) {
                        continue;
                    }
                    if (fnInfo != nullptr
                        && std::find(fnInfo->failTypes.begin(), fnInfo->failTypes.end(), et)
                            != fnInfo->failTypes.end()) {
                        continue;
                    }
                    const auto enameOpt = formatTypeForTargetModule(doc, et);
                    if (!enameOpt || enameOpt->empty()) {
                        unnameableErr = true;
                        continue;
                    }
                    const std::string& ename = *enameOpt;
                    if (!existingFailsText.contains(ename)
                        && std::find(errNames.begin(), errNames.end(), ename) == errNames.end()) {
                        errNames.push_back(ename);
                    }
                }
                if (unnameableErr) {
                    continue;
                }
                if (errNames.empty() && candidateErrs.empty()) {
                    std::string parsedErr;
                    if (extractQuotedAfter(d.message, "error type '", parsedErr)
                        && !existingFailsText.contains(parsedErr)) {
                        errNames.push_back(std::move(parsedErr));
                    }
                }
                if (errNames.empty()) {
                    continue;
                }

                std::string errText;
                for (size_t i = 0; i < errNames.size(); ++i) {
                    if (i > 0U) {
                        errText += " | ";
                    }
                    errText += errNames[i];
                }

                const std::string key = std::to_string(fnNode) + ":fails:" + errText;
                if (!dedupKeys.insert(key).second) {
                    continue;
                }

                uint32_t insertOff = 0U;
                std::string newText;
                if (lastNonRestFails != kInvalidNode) {
                    insertOff = spanEndOff(lastNonRestFails);
                    newText = " | " + errText;
                } else if (firstRestFails != kInvalidNode) {
                    insertOff = doc.ast.spans[firstRestFails].offset;
                    newText = errText + " | ";
                } else {
                    if (lastNeeds != kInvalidNode) {
                        insertOff = spanEndOff(lastNeeds);
                    } else if (retTy != kInvalidNode) {
                        insertOff = spanEndOff(retTy);
                    } else {
                        insertOff = findFnCloseParenEnd(sf, fnStart, bodyStart);
                    }
                    newText = " fails " + errText;
                    if (insertOff < sf.content.size() && !isAsciiSpace(sf.content[insertOff])) {
                        newText.push_back(' ');
                    }
                }
                actions.push_back(ActionEntry{"Add `fails " + errText + "` to function signature", insertOff,
                                              std::move(newText), &d, dRange});
            }
        }

        std::string res = "[";
        for (size_t i = 0; i < actions.size(); ++i) {
            if (i > 0U) {
                res.push_back(',');
            }
            const auto& act = actions[i];
            const LspPosition editPos = offsetToPosition(sf, act.insertOff);
            const LspRange editRange{editPos, editPos};
            res += "{\"title\":";
            appendJsonString(res, act.title);
            res += ",\"kind\":\"quickfix\",\"isPreferred\":true,\"diagnostics\":[";
            if (act.diag != nullptr) {
                int sev = 1;
                if (act.diag->severity == Severity::Warning) {
                    sev = 2;
                } else if (act.diag->severity == Severity::Note) {
                    sev = 3;
                }
                res += "{\"range\":";
                appendRangeJson(res, act.diagRange);
                res += ",\"severity\":" + std::to_string(sev);
                if (!act.diag->code.empty()) {
                    res += ",\"code\":";
                    appendJsonString(res, act.diag->code);
                }
                res += ",\"source\":\"stria\",\"message\":";
                appendJsonString(res, act.diag->message);
                res.push_back('}');
            }
            res += "],\"edit\":{\"changes\":{";
            appendJsonString(res, uri);
            res += ":[{\"range\":";
            appendRangeJson(res, editRange);
            res += ",\"newText\":";
            appendJsonString(res, act.newText);
            res += "}]}}}";
        }
        res.push_back(']');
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

int runLspServer(std::istream& in, std::ostream& out, TargetInfo target)
{
    constexpr size_t kMaxHeadersPerFrame = 64U;
    constexpr size_t kMaxHeaderLineBytes = 8192U;

    LspDetail::LspSession session;
    session.setTarget(target);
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
