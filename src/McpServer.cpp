// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "McpServer.h"

#include "Manifest.h"
#include "Query.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <istream>
#include <locale>
#include <ostream>
#include <sstream>

#ifndef STRIA_VERSION
#define STRIA_VERSION "0.1.0"
#endif

namespace Stria {

const JsonValue* JsonValue::find(std::string_view key) const
{
    if (kind != Kind::Object) {
        return nullptr;
    }
    const size_t n = std::min(objKeys.size(), objVals.size());
    for (size_t i = 0; i < n; ++i) {
        if (objKeys[i] == key) {
            return &objVals[i];
        }
    }
    return nullptr;
}

namespace {

void appendUtf8CodePoint(std::string& out, uint32_t cp)
{
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | ((cp >> 6U) & 0x1FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | ((cp >> 12U) & 0x0FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0x10FFFFU) {
        out.push_back(static_cast<char>(0xF0U | ((cp >> 18U) & 0x07U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

class JsonParser
{
public:
    explicit JsonParser(std::string_view input, size_t maxBytes = kMcpMaxMessageBytes)
        : m_in(input)
        , m_maxBytes(maxBytes)
    {
    }

    bool parse(JsonValue& out, std::string& errOut)
    {
        if (m_in.size() > m_maxBytes) {
            errOut = "message exceeds maximum size limit";
            return false;
        }
        skipWs();
        if (!parseValue(out, errOut)) {
            return false;
        }
        skipWs();
        if (m_pos != m_in.size()) {
            errOut = "unexpected trailing characters after JSON value";
            return false;
        }
        return true;
    }

private:
    std::string_view m_in;
    size_t m_maxBytes = kMcpMaxMessageBytes;
    size_t m_pos = 0;
    uint32_t m_depth = 0;

    void skipWs()
    {
        while (m_pos < m_in.size()) {
            const char c = m_in[m_pos];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++m_pos;
            } else {
                break;
            }
        }
    }

    bool parseHex4(uint32_t& out)
    {
        if (m_pos + 4 > m_in.size()) {
            return false;
        }
        uint32_t val = 0;
        for (size_t i = 0; i < 4; ++i) {
            const char c = m_in[m_pos++];
            uint32_t d = 0;
            if (c >= '0' && c <= '9') {
                d = static_cast<uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                d = static_cast<uint32_t>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                d = static_cast<uint32_t>(c - 'A' + 10);
            } else {
                return false;
            }
            val = (val << 4U) | d;
        }
        out = val;
        return true;
    }

    bool parseString(std::string& out, std::string& errOut)
    {
        if (m_pos >= m_in.size() || m_in[m_pos] != '"') {
            errOut = "expected '\"'";
            return false;
        }
        ++m_pos;
        out.clear();
        while (m_pos < m_in.size()) {
            const unsigned char c = static_cast<unsigned char>(m_in[m_pos++]);
            if (c == '"') {
                return true;
            }
            if (c < 0x20U) {
                errOut = "unescaped control character in JSON string";
                return false;
            }
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (m_pos >= m_in.size()) {
                errOut = "unterminated escape sequence in JSON string";
                return false;
            }
            const char esc = m_in[m_pos++];
            switch (esc) {
            case '"':
                out.push_back('"');
                break;
            case '\\':
                out.push_back('\\');
                break;
            case '/':
                out.push_back('/');
                break;
            case 'b':
                out.push_back('\b');
                break;
            case 'f':
                out.push_back('\f');
                break;
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            case 'u': {
                uint32_t cp = 0;
                if (!parseHex4(cp)) {
                    errOut = "invalid \\uXXXX escape in JSON string";
                    return false;
                }
                if (cp >= 0xD800U && cp <= 0xDBFFU) {
                    if (m_pos + 2 > m_in.size() || m_in[m_pos] != '\\' || m_in[m_pos + 1] != 'u') {
                        errOut = "unpaired high surrogate in JSON string";
                        return false;
                    }
                    m_pos += 2;
                    uint32_t low = 0;
                    if (!parseHex4(low) || low < 0xDC00U || low > 0xDFFFU) {
                        errOut = "invalid low surrogate in JSON string";
                        return false;
                    }
                    cp = 0x10000U + (((cp - 0xD800U) << 10U) | (low - 0xDC00U));
                } else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
                    errOut = "unexpected low surrogate in JSON string";
                    return false;
                }
                appendUtf8CodePoint(out, cp);
                break;
            }
            default:
                errOut = "invalid escape sequence in JSON string";
                return false;
            }
        }
        errOut = "unterminated JSON string";
        return false;
    }

    bool parseNumber(JsonValue& out, std::string& errOut)
    {
        const size_t start = m_pos;
        bool isNeg = false;
        if (m_pos < m_in.size() && m_in[m_pos] == '-') {
            isNeg = true;
            ++m_pos;
        }
        if (m_pos >= m_in.size() || !std::isdigit(static_cast<unsigned char>(m_in[m_pos]))) {
            errOut = "invalid JSON number";
            return false;
        }
        if (m_in[m_pos] == '0') {
            ++m_pos;
            if (m_pos < m_in.size() && std::isdigit(static_cast<unsigned char>(m_in[m_pos]))) {
                errOut = "leading zeros are not allowed in JSON numbers";
                return false;
            }
        } else {
            while (m_pos < m_in.size() && std::isdigit(static_cast<unsigned char>(m_in[m_pos]))) {
                ++m_pos;
            }
        }
        bool isFloat = false;
        if (m_pos < m_in.size() && m_in[m_pos] == '.') {
            isFloat = true;
            ++m_pos;
            if (m_pos >= m_in.size() || !std::isdigit(static_cast<unsigned char>(m_in[m_pos]))) {
                errOut = "invalid fractional JSON number";
                return false;
            }
            while (m_pos < m_in.size() && std::isdigit(static_cast<unsigned char>(m_in[m_pos]))) {
                ++m_pos;
            }
        }
        if (m_pos < m_in.size() && (m_in[m_pos] == 'e' || m_in[m_pos] == 'E')) {
            isFloat = true;
            ++m_pos;
            if (m_pos < m_in.size() && (m_in[m_pos] == '+' || m_in[m_pos] == '-')) {
                ++m_pos;
            }
            if (m_pos >= m_in.size() || !std::isdigit(static_cast<unsigned char>(m_in[m_pos]))) {
                errOut = "invalid exponent in JSON number";
                return false;
            }
            while (m_pos < m_in.size() && std::isdigit(static_cast<unsigned char>(m_in[m_pos]))) {
                ++m_pos;
            }
        }

        const std::string_view tok = m_in.substr(start, m_pos - start);
        if (!isFloat) {
            if (isNeg) {
                int64_t iv = 0;
                const auto [ptr, ec] = std::from_chars(tok.data(), tok.data() + tok.size(), iv);
                if (ec == std::errc{} && ptr == tok.data() + tok.size()) {
                    out.kind = JsonValue::Kind::Int;
                    out.intVal = iv;
                    return true;
                }
            } else {
                int64_t iv = 0;
                const auto [iptr, iec] = std::from_chars(tok.data(), tok.data() + tok.size(), iv);
                if (iec == std::errc{} && iptr == tok.data() + tok.size()) {
                    out.kind = JsonValue::Kind::Int;
                    out.intVal = iv;
                    return true;
                }
                uint64_t uv = 0;
                const auto [uptr, uec] = std::from_chars(tok.data(), tok.data() + tok.size(), uv);
                if (uec == std::errc{} && uptr == tok.data() + tok.size()) {
                    out.kind = JsonValue::Kind::Uint;
                    out.uintVal = uv;
                    return true;
                }
            }
        }

        std::istringstream iss{std::string(tok)};
        iss.imbue(std::locale::classic());
        double dv = 0.0;
        iss >> dv;
        if (iss.fail() || !iss.eof() || !std::isfinite(dv)) {
            errOut = "JSON number out of range";
            return false;
        }
        out.kind = JsonValue::Kind::Double;
        out.doubleVal = dv;
        return true;
    }

    bool parseArray(JsonValue& out, std::string& errOut)
    {
        if (m_depth >= kMcpMaxJsonDepth) {
            errOut = "JSON nesting depth exceeds limit";
            return false;
        }
        ++m_depth;
        ++m_pos; // '['
        out.kind = JsonValue::Kind::Array;
        out.arrVal.clear();
        skipWs();
        if (m_pos < m_in.size() && m_in[m_pos] == ']') {
            ++m_pos;
            --m_depth;
            return true;
        }
        while (true) {
            skipWs();
            JsonValue elem;
            if (!parseValue(elem, errOut)) {
                --m_depth;
                return false;
            }
            out.arrVal.push_back(std::move(elem));
            skipWs();
            if (m_pos >= m_in.size()) {
                errOut = "unterminated JSON array";
                --m_depth;
                return false;
            }
            if (m_in[m_pos] == ']') {
                ++m_pos;
                --m_depth;
                return true;
            }
            if (m_in[m_pos] != ',') {
                errOut = "expected ',' or ']' in JSON array";
                --m_depth;
                return false;
            }
            ++m_pos;
        }
    }

    bool parseObject(JsonValue& out, std::string& errOut)
    {
        if (m_depth >= kMcpMaxJsonDepth) {
            errOut = "JSON nesting depth exceeds limit";
            return false;
        }
        ++m_depth;
        ++m_pos; // '{'
        out.kind = JsonValue::Kind::Object;
        out.objKeys.clear();
        out.objVals.clear();
        skipWs();
        if (m_pos < m_in.size() && m_in[m_pos] == '}') {
            ++m_pos;
            --m_depth;
            return true;
        }
        while (true) {
            skipWs();
            std::string key;
            if (!parseString(key, errOut)) {
                --m_depth;
                return false;
            }
            skipWs();
            if (m_pos >= m_in.size() || m_in[m_pos] != ':') {
                errOut = "expected ':' after JSON object key";
                --m_depth;
                return false;
            }
            ++m_pos;
            skipWs();
            JsonValue val;
            if (!parseValue(val, errOut)) {
                --m_depth;
                return false;
            }
            out.objKeys.push_back(std::move(key));
            out.objVals.push_back(std::move(val));
            skipWs();
            if (m_pos >= m_in.size()) {
                errOut = "unterminated JSON object";
                --m_depth;
                return false;
            }
            if (m_in[m_pos] == '}') {
                ++m_pos;
                --m_depth;
                return true;
            }
            if (m_in[m_pos] != ',') {
                errOut = "expected ',' or '}' in JSON object";
                --m_depth;
                return false;
            }
            ++m_pos;
        }
    }

    bool parseValue(JsonValue& out, std::string& errOut)
    {
        skipWs();
        if (m_pos >= m_in.size()) {
            errOut = "unexpected end of JSON input";
            return false;
        }
        const char c = m_in[m_pos];
        if (c == '{') {
            return parseObject(out, errOut);
        }
        if (c == '[') {
            return parseArray(out, errOut);
        }
        if (c == '"') {
            out.kind = JsonValue::Kind::String;
            return parseString(out.strVal, errOut);
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            return parseNumber(out, errOut);
        }
        if (m_in.substr(m_pos).starts_with("true")) {
            m_pos += 4;
            out.kind = JsonValue::Kind::Bool;
            out.boolVal = true;
            return true;
        }
        if (m_in.substr(m_pos).starts_with("false")) {
            m_pos += 5;
            out.kind = JsonValue::Kind::Bool;
            out.boolVal = false;
            return true;
        }
        if (m_in.substr(m_pos).starts_with("null")) {
            m_pos += 4;
            out.kind = JsonValue::Kind::Null;
            return true;
        }
        errOut = "unexpected character in JSON input";
        return false;
    }
};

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

std::string makeMcpToolResult(const JsonValue* id, std::string_view textPayload, bool isError)
{
    std::string body = "{\"content\":[{\"type\":\"text\",\"text\":";
    appendJsonString(body, textPayload);
    body += "}],\"isError\":";
    body += isError ? "true" : "false";
    body.push_back('}');
    return makeJsonRpcResult(id, body);
}

std::string makeMcpToolErrorJson(std::string_view msg)
{
    std::string out = "{\"ok\":false,\"error\":";
    appendJsonString(out, msg);
    out += "}\n";
    return out;
}

bool hasEmbeddedNul(std::string_view s)
{
    return s.find('\0') != std::string_view::npos;
}

bool extractRequiredString(const JsonValue& args, std::string_view key, std::string& out, std::string& errOut)
{
    const JsonValue* v = args.find(key);
    if (v == nullptr || v->kind != JsonValue::Kind::String || v->strVal.empty()) {
        errOut = "missing or invalid required string parameter '" + std::string(key) + "'";
        return false;
    }
    out = v->strVal;
    return true;
}

bool extractOptionalString(const JsonValue& args, std::string_view key, std::string& out, std::string& errOut)
{
    const JsonValue* v = args.find(key);
    if (v == nullptr || v->kind == JsonValue::Kind::Null) {
        return true;
    }
    if (v->kind != JsonValue::Kind::String) {
        errOut = "parameter '" + std::string(key) + "' must be a string";
        return false;
    }
    out = v->strVal;
    return true;
}

bool extractOptionalBool(const JsonValue& args, std::string_view key, bool& out, std::string& errOut)
{
    const JsonValue* v = args.find(key);
    if (v == nullptr || v->kind == JsonValue::Kind::Null) {
        return true;
    }
    if (v->kind != JsonValue::Kind::Bool) {
        errOut = "parameter '" + std::string(key) + "' must be a boolean";
        return false;
    }
    out = v->boolVal;
    return true;
}

bool extractOptionalStringArray(const JsonValue& args, std::string_view key, std::vector<std::string>& out,
                                std::string& errOut)
{
    const JsonValue* v = args.find(key);
    if (v == nullptr || v->kind == JsonValue::Kind::Null) {
        return true;
    }
    if (v->kind != JsonValue::Kind::Array) {
        errOut = "parameter '" + std::string(key) + "' must be an array of strings";
        return false;
    }
    out.clear();
    out.reserve(v->arrVal.size());
    for (const auto& elem : v->arrVal) {
        if (elem.kind != JsonValue::Kind::String) {
            errOut = "every element of '" + std::string(key) + "' must be a string";
            return false;
        }
        out.push_back(elem.strVal);
    }
    return true;
}

std::string buildToolsListJson()
{
    return R"({"tools":[)"
           R"({"name":"stria_check","description":"Type-check and validate a Stria file or project, returning structured JSON diagnostics.","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Path to a .stria file, project directory, or stria.toml."}},"required":["path"],"additionalProperties":false}},)"
           R"({"name":"stria_query_symbols","description":"List modules and declared symbols (functions, types, caps, capsets, consts, tests) with exact spans.","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Path to a .stria file, project directory, or stria.toml."},"module":{"type":"string","description":"Optional module path filter."},"filter":{"type":"string","description":"Optional substring or /regex/ filter on symbol names."},"regex":{"type":"boolean","description":"When true, treat 'filter' as a linear-time regular expression."}},"required":["path"],"additionalProperties":false}},)"
           R"({"name":"stria_query_type","description":"Inspect a Stria type, function, const, or capability with traits, layout summary, and members.","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Path to a .stria file, project directory, or stria.toml."},"name":{"type":"string","description":"Bare or module-qualified symbol name."},"module":{"type":"string","description":"Optional module path filter."}},"required":["path","name"],"additionalProperties":false}},)"
           R"({"name":"stria_query_layout","description":"Inspect exact byte and bit layout, padding holes, alignment, and ABI hash of a Stria type.","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Path to a .stria file, project directory, or stria.toml."},"type_name":{"type":"string","description":"Bare or module-qualified type name."},"module":{"type":"string","description":"Optional module path filter."}},"required":["path","type_name"],"additionalProperties":false}},)"
           R"({"name":"stria_query_cap_trace","description":"Trace direct and transitive capability requirements for a Stria function across calls and discharge scopes.","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Path to a .stria file, project directory, or stria.toml."},"fn_name":{"type":"string","description":"Bare or module-qualified function name."},"cap":{"type":"string","description":"Optional capability name to filter chains."},"module":{"type":"string","description":"Optional module path filter."}},"required":["path","fn_name"],"additionalProperties":false}},)"
           R"({"name":"stria_query_c","description":"Inspect C structs, enums, typedefs, functions, and macros from a project or direct .h header.","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Path to a Stria project/file or direct C header."},"filter":{"type":"string","description":"Optional substring or /regex/ filter."},"regex":{"type":"boolean","description":"When true, treat 'filter' as a linear-time regular expression."},"include_dirs":{"type":"array","items":{"type":"string"},"description":"Optional safe include directories."},"defines":{"type":"array","items":{"type":"string"},"description":"Optional preprocessor defines (NAME or NAME=VALUE)."}},"required":["path"],"additionalProperties":false}},)"
           R"({"name":"stria_query_cpp","description":"Inspect C++ classes, structs, enums, typedefs, functions, methods, and macros from a project or direct .hpp header.","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Path to a Stria project/file or direct C++ header."},"std":{"type":"string","description":"Optional C++ standard (e.g. c++23, c++20)."},"filter":{"type":"string","description":"Optional substring or /regex/ filter."},"regex":{"type":"boolean","description":"When true, treat 'filter' as a linear-time regular expression."},"include_dirs":{"type":"array","items":{"type":"string"},"description":"Optional safe include directories."},"defines":{"type":"array","items":{"type":"string"},"description":"Optional preprocessor defines (NAME or NAME=VALUE)."}},"required":["path"],"additionalProperties":false}},)"
           R"({"name":"stria_query_ir","description":"Inspect lowered SoA RVSDG IR regions, nodes, and GVN/CSE, constant-folding, and bounds-check elimination counts.","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Path to a .stria file, project directory, or stria.toml."},"fn_name":{"type":"string","description":"Optional bare or module-qualified function name."},"module":{"type":"string","description":"Optional module path filter."}},"required":["path"],"additionalProperties":false}},)"
           R"({"name":"stria_query_shader","description":"Inspect vertex, fragment, and compute shader reflection metadata, bindings, inputs, outputs, push constants, and specialization constants.","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Path to a .stria file, project directory, or stria.toml."},"shader":{"type":"string","description":"Optional bare or module-qualified shader name."},"module":{"type":"string","description":"Optional module path filter."}},"required":["path"],"additionalProperties":false}})"
           R"(]})";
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

bool readBoundedLine(std::istream& in, std::string& out, size_t maxBytes, bool& exceeded)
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

} // namespace

bool parseJson(std::string_view input, JsonValue& out, std::string& errOut, size_t maxBytes)
{
    JsonParser parser(input, maxBytes);
    return parser.parse(out, errOut);
}

std::optional<std::string> handleMcpRequest(std::string_view jsonLine)
{
    if (jsonLine.size() > kMcpMaxMessageBytes) {
        return makeJsonRpcError(nullptr, -32700, "Parse error: message exceeds maximum size limit");
    }

    JsonValue req;
    std::string parseErr;
    if (!parseJson(jsonLine, req, parseErr)) {
        return makeJsonRpcError(nullptr, -32700, "Parse error: " + parseErr);
    }

    if (req.kind != JsonValue::Kind::Object) {
        return makeJsonRpcError(nullptr, -32600, "Invalid Request: expected JSON object");
    }

    const JsonValue* idVal = req.find("id");
    if (!isValidJsonRpcId(idVal)) {
        return makeJsonRpcError(nullptr, -32600, "Invalid Request: invalid 'id' type");
    }

    const JsonValue* jsonrpcVal = req.find("jsonrpc");
    if (jsonrpcVal == nullptr || jsonrpcVal->kind != JsonValue::Kind::String || jsonrpcVal->strVal != "2.0") {
        return makeJsonRpcError(idVal, -32600, "Invalid Request: missing or unsupported 'jsonrpc' version");
    }

    const JsonValue* methodVal = req.find("method");
    if (methodVal == nullptr || methodVal->kind != JsonValue::Kind::String || methodVal->strVal.empty()) {
        return makeJsonRpcError(idVal, -32600, "Invalid Request: missing 'method'");
    }

    const std::string& method = methodVal->strVal;
    const bool isNotification = (idVal == nullptr);

    if (isNotification && method.starts_with("notifications/")) {
        return std::nullopt;
    }

    if (method == "initialize") {
        if (isNotification) {
            return std::nullopt;
        }
        std::string res =
            R"({"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"stria","version":)";
        appendJsonString(res, STRIA_VERSION);
        res += "}}";
        return makeJsonRpcResult(idVal, res);
    }

    if (method == "ping") {
        if (isNotification) {
            return std::nullopt;
        }
        return makeJsonRpcResult(idVal, "{}");
    }

    if (method == "tools/list") {
        if (isNotification) {
            return std::nullopt;
        }
        return makeJsonRpcResult(idVal, buildToolsListJson());
    }

    if (method == "tools/call") {
        if (isNotification) {
            return std::nullopt;
        }
        const JsonValue* params = req.find("params");
        if (params == nullptr || params->kind != JsonValue::Kind::Object) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: expected 'params' object");
        }
        const JsonValue* nameVal = params->find("name");
        if (nameVal == nullptr || nameVal->kind != JsonValue::Kind::String || nameVal->strVal.empty()) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: missing tool 'name'");
        }
        JsonValue emptyArgs;
        emptyArgs.kind = JsonValue::Kind::Object;
        const JsonValue* argsVal = params->find("arguments");
        if (argsVal != nullptr && argsVal->kind != JsonValue::Kind::Object) {
            return makeJsonRpcError(idVal, -32602, "Invalid params: 'arguments' must be an object");
        }
        const JsonValue& args = (argsVal != nullptr) ? *argsVal : emptyArgs;
        const std::string& toolName = nameVal->strVal;
        std::string paramErr;

        if (toolName == "stria_check") {
            std::string path;
            if (!extractRequiredString(args, "path", path, paramErr)) {
                return makeJsonRpcError(idVal, -32602, "Invalid params: " + paramErr);
            }
            if (hasEmbeddedNul(path)) {
                return makeMcpToolResult(idVal, makeMcpToolErrorJson("invalid path containing embedded NUL byte"),
                                         /*isError=*/true);
            }
            const QueryResult qr = queryCheck(path);
            return makeMcpToolResult(idVal, qr.json, /*isError=*/false);
        }

        if (toolName == "stria_query_symbols") {
            SymbolsQueryOptions opts;
            if (!extractRequiredString(args, "path", opts.path, paramErr)
                || !extractOptionalString(args, "module", opts.moduleFilter, paramErr)
                || !extractOptionalString(args, "filter", opts.nameFilter, paramErr)
                || !extractOptionalBool(args, "regex", opts.filterIsRegex, paramErr)) {
                return makeJsonRpcError(idVal, -32602, "Invalid params: " + paramErr);
            }
            if (hasEmbeddedNul(opts.path)) {
                return makeMcpToolResult(idVal, makeMcpToolErrorJson("invalid path containing embedded NUL byte"),
                                         /*isError=*/true);
            }
            const QueryResult qr = querySymbols(opts);
            return makeMcpToolResult(idVal, qr.json, !qr.ok);
        }

        if (toolName == "stria_query_type") {
            TypeQueryOptions opts;
            if (!extractRequiredString(args, "path", opts.path, paramErr)
                || !extractRequiredString(args, "name", opts.name, paramErr)
                || !extractOptionalString(args, "module", opts.moduleFilter, paramErr)) {
                return makeJsonRpcError(idVal, -32602, "Invalid params: " + paramErr);
            }
            if (hasEmbeddedNul(opts.path)) {
                return makeMcpToolResult(idVal, makeMcpToolErrorJson("invalid path containing embedded NUL byte"),
                                         /*isError=*/true);
            }
            const QueryResult qr = queryType(opts);
            return makeMcpToolResult(idVal, qr.json, !qr.ok);
        }

        if (toolName == "stria_query_layout") {
            LayoutQueryOptions opts;
            if (!extractRequiredString(args, "path", opts.path, paramErr)
                || !extractRequiredString(args, "type_name", opts.typeName, paramErr)
                || !extractOptionalString(args, "module", opts.moduleFilter, paramErr)) {
                return makeJsonRpcError(idVal, -32602, "Invalid params: " + paramErr);
            }
            if (hasEmbeddedNul(opts.path)) {
                return makeMcpToolResult(idVal, makeMcpToolErrorJson("invalid path containing embedded NUL byte"),
                                         /*isError=*/true);
            }
            const QueryResult qr = queryLayout(opts);
            return makeMcpToolResult(idVal, qr.json, !qr.ok);
        }

        if (toolName == "stria_query_cap_trace") {
            CapTraceQueryOptions opts;
            if (!extractRequiredString(args, "path", opts.path, paramErr)
                || !extractRequiredString(args, "fn_name", opts.fnName, paramErr)
                || !extractOptionalString(args, "cap", opts.capFilter, paramErr)
                || !extractOptionalString(args, "module", opts.moduleFilter, paramErr)) {
                return makeJsonRpcError(idVal, -32602, "Invalid params: " + paramErr);
            }
            if (hasEmbeddedNul(opts.path)) {
                return makeMcpToolResult(idVal, makeMcpToolErrorJson("invalid path containing embedded NUL byte"),
                                         /*isError=*/true);
            }
            const QueryResult qr = queryCapTrace(opts);
            return makeMcpToolResult(idVal, qr.json, !qr.ok);
        }

        if (toolName == "stria_query_c" || toolName == "stria_query_cpp") {
            HeaderQueryOptions opts;
            opts.lang = (toolName == "stria_query_cpp") ? CIndexLang::Cpp : CIndexLang::C;
            if (!extractRequiredString(args, "path", opts.path, paramErr)
                || !extractOptionalString(args, "filter", opts.filter, paramErr)
                || !extractOptionalBool(args, "regex", opts.filterIsRegex, paramErr)
                || !extractOptionalStringArray(args, "include_dirs", opts.includeDirs, paramErr)
                || !extractOptionalStringArray(args, "defines", opts.defines, paramErr)) {
                return makeJsonRpcError(idVal, -32602, "Invalid params: " + paramErr);
            }
            if (hasEmbeddedNul(opts.path)) {
                return makeMcpToolResult(idVal, makeMcpToolErrorJson("invalid path containing embedded NUL byte"),
                                         /*isError=*/true);
            }
            if (toolName == "stria_query_cpp") {
                if (!extractOptionalString(args, "std", opts.cppStd, paramErr)) {
                    return makeJsonRpcError(idVal, -32602, "Invalid params: " + paramErr);
                }
                if (!opts.cppStd.empty() && !isSafeCppStd(opts.cppStd)) {
                    return makeMcpToolResult(idVal, makeMcpToolErrorJson("unsafe C++ standard '" + opts.cppStd + "'"),
                                             /*isError=*/true);
                }
            }
            for (const auto& d : opts.includeDirs) {
                if (!isSafeSystemPath(d)) {
                    return makeMcpToolResult(idVal, makeMcpToolErrorJson("unsafe include directory '" + d + "'"),
                                             /*isError=*/true);
                }
            }
            for (const auto& def : opts.defines) {
                if (!isSafeDefineString(def)) {
                    return makeMcpToolResult(idVal, makeMcpToolErrorJson("unsafe preprocessor define '" + def + "'"),
                                             /*isError=*/true);
                }
            }
            const QueryResult qr = queryHeader(opts);
            return makeMcpToolResult(idVal, qr.json, !qr.ok);
        }

        if (toolName == "stria_query_ir") {
            IrQueryOptions opts;
            if (!extractRequiredString(args, "path", opts.path, paramErr)
                || !extractOptionalString(args, "fn_name", opts.fnName, paramErr)
                || !extractOptionalString(args, "module", opts.moduleFilter, paramErr)) {
                return makeJsonRpcError(idVal, -32602, "Invalid params: " + paramErr);
            }
            if (hasEmbeddedNul(opts.path)) {
                return makeMcpToolResult(idVal, makeMcpToolErrorJson("invalid path containing embedded NUL byte"),
                                         /*isError=*/true);
            }
            const QueryResult qr = queryIr(opts);
            return makeMcpToolResult(idVal, qr.json, !qr.ok);
        }

        if (toolName == "stria_query_shader") {
            ShaderQueryOptions opts;
            if (!extractRequiredString(args, "path", opts.path, paramErr)
                || !extractOptionalString(args, "shader", opts.shaderFilter, paramErr)
                || !extractOptionalString(args, "module", opts.moduleFilter, paramErr)) {
                return makeJsonRpcError(idVal, -32602, "Invalid params: " + paramErr);
            }
            if (hasEmbeddedNul(opts.path)) {
                return makeMcpToolResult(idVal, makeMcpToolErrorJson("invalid path containing embedded NUL byte"),
                                         /*isError=*/true);
            }
            const QueryResult qr = queryShader(opts);
            return makeMcpToolResult(idVal, qr.json, !qr.ok);
        }

        return makeJsonRpcError(idVal, -32602, "Invalid params: unknown tool '" + toolName + "'");
    }

    if (isNotification) {
        return std::nullopt;
    }
    return makeJsonRpcError(idVal, -32601, "Method not found: " + method);
}

int runMcpServer(std::istream& in, std::ostream& out)
{
    constexpr size_t kMaxHeadersPerFrame = 64U;
    std::string line;
    bool exceeded = false;
    bool contentLengthMode = false;

    auto emitFramed = [&](std::string_view payload, bool useContentLength) {
        if (useContentLength) {
            out << "Content-Length: " << payload.size() << "\r\n\r\n" << payload;
        } else {
            out << payload << '\n';
        }
        out.flush();
    };

    while (readBoundedLine(in, line, kMcpMaxMessageBytes, exceeded)) {
        if (exceeded) {
            const std::string errResp =
                makeJsonRpcError(nullptr, -32700, "Parse error: message exceeds maximum size limit");
            emitFramed(errResp, contentLengthMode);
            continue;
        }

        // Skip empty / whitespace-only lines between frames.
        size_t firstNonWs = 0;
        while (firstNonWs < line.size() && std::isspace(static_cast<unsigned char>(line[firstNonWs])) != 0) {
            ++firstNonWs;
        }
        if (firstNonWs == line.size()) {
            continue;
        }

        const std::string_view trimmed(line.data() + firstNonWs, line.size() - firstNonWs);
        if (startsWithCaseInsensitive(trimmed, "content-length:")
            || startsWithCaseInsensitive(trimmed, "content-type:")) {
            // Content-Length framed JSON-RPC 2.0 (LSP / MCP header framing).
            contentLengthMode = true;
            bool haveLen = false;
            size_t contentLen = 0;
            bool badHeader = false;
            size_t headerCount = 1U;
            bool sawHeaderEnd = false;

            auto parseHeaderLine = [&](std::string_view hdr) {
                while (!hdr.empty() && std::isspace(static_cast<unsigned char>(hdr.front())) != 0) {
                    hdr.remove_prefix(1);
                }
                if (!startsWithCaseInsensitive(hdr, "content-length:")) {
                    return;
                }
                if (haveLen) {
                    badHeader = true;
                    return;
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
                if (ec != std::errc{} || ptr != val.data() + val.size() || parsed > kMcpMaxMessageBytes) {
                    badHeader = true;
                    return;
                }
                contentLen = static_cast<size_t>(parsed);
                haveLen = true;
            };

            parseHeaderLine(trimmed);

            // Read remaining headers until empty line.
            std::string hdrLine;
            bool hdrExceeded = false;
            while (readBoundedLine(in, hdrLine, 8192U, hdrExceeded)) {
                if (hdrExceeded) {
                    badHeader = true;
                }
                if (hdrLine.empty()) {
                    sawHeaderEnd = true;
                    break;
                }
                ++headerCount;
                if (headerCount > kMaxHeadersPerFrame) {
                    badHeader = true;
                    break;
                }
                parseHeaderLine(hdrLine);
            }

            if (badHeader) {
                const std::string errResp =
                    makeJsonRpcError(nullptr, -32700, "Parse error: invalid or oversized Content-Length header");
                emitFramed(errResp, /*useContentLength=*/true);
                break;
            }
            if (!sawHeaderEnd) {
                break;
            }
            if (!haveLen) {
                const std::string errResp =
                    makeJsonRpcError(nullptr, -32700, "Parse error: missing Content-Length header");
                emitFramed(errResp, /*useContentLength=*/true);
                break;
            }

            std::string body(contentLen, '\0');
            if (contentLen > 0) {
                in.read(body.data(), static_cast<std::streamsize>(contentLen));
                if (static_cast<size_t>(in.gcount()) != contentLen) {
                    break;
                }
            }

            const auto resp = handleMcpRequest(body);
            if (resp.has_value()) {
                emitFramed(*resp, /*useContentLength=*/true);
            }
        } else {
            // Line-delimited NDJSON JSON-RPC 2.0 framing.
            const auto resp = handleMcpRequest(trimmed);
            if (resp.has_value()) {
                emitFramed(*resp, /*useContentLength=*/false);
            }
        }
    }

    return 0;
}

} // namespace Stria
