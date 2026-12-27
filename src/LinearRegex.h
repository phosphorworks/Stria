// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Stria {

struct RegexMatch
{
    size_t start = 0;
    size_t end = 0;
};

struct ParsedFilterPattern
{
    std::string pattern;
    bool isRegex = false;
};

// Resolves CLI/MCP filter text into either a literal substring or a regex pattern.
// When forceRegex is true, returns raw verbatim in regex mode.
// Otherwise, /pattern/ delimiters enable regex mode while all other strings stay literal.
ParsedFilterPattern parseFilterPattern(std::string_view raw, bool forceRegex);

// Linear-time Thompson NFA regular expression engine matching the std/regex dialect.
class LinearRegex
{
public:
    enum class InstKind : uint8_t {
        Char,
        Any,
        Class,
        NegClass,
        Jump,
        Split,
        Save,
        AssertStart,
        AssertEnd,
        AssertWord,
        AssertNonWord,
        Match,
    };

    struct CharRange
    {
        uint32_t lo = 0;
        uint32_t hi = 0;
    };

    struct Inst
    {
        InstKind kind = InstKind::Match;
        uint32_t a = 0;
        uint32_t b = 0;
    };

    static std::expected<LinearRegex, std::string> compile(std::string_view pattern);

    [[nodiscard]] bool isMatch(std::string_view text) const;
    [[nodiscard]] std::optional<RegexMatch> find(std::string_view text) const;

private:
    std::vector<Inst> m_insts;
    std::vector<CharRange> m_ranges;

    [[nodiscard]] bool classMatches(uint32_t rangeStart, uint32_t rangeLen, uint32_t cp) const;
    [[nodiscard]] bool instMatchesCp(const Inst& inst, uint32_t cp) const;
};

} // namespace Stria
