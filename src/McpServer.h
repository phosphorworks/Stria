// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace Stria {

inline constexpr size_t kMcpMaxMessageBytes = 4U * 1024U * 1024U; // 4 MiB
inline constexpr uint32_t kMcpMaxJsonDepth = 64U;

struct JsonValue
{
    enum class Kind : uint8_t {
        Null = 0,
        Bool,
        Int,
        Uint,
        Double,
        String,
        Array,
        Object,
    };

    Kind kind = Kind::Null;
    bool boolVal = false;
    int64_t intVal = 0;
    uint64_t uintVal = 0;
    double doubleVal = 0.0;
    std::string strVal;
    std::vector<JsonValue> arrVal;
    std::vector<std::string> objKeys;
    std::vector<JsonValue> objVals;

    const JsonValue* find(std::string_view key) const;
};

// Parse strict RFC 8259 JSON with bounded size (maxBytes) and nesting depth (kMcpMaxJsonDepth).
bool parseJson(std::string_view input, JsonValue& out, std::string& errOut, size_t maxBytes = kMcpMaxMessageBytes);

// Process one JSON-RPC 2.0 MCP request; returns std::nullopt for notifications.
std::optional<std::string> handleMcpRequest(std::string_view jsonLine);

// Run the stdio MCP JSON-RPC 2.0 loop, auto-detecting Content-Length framing and NDJSON lines.
int runMcpServer(std::istream& in, std::ostream& out);

} // namespace Stria
