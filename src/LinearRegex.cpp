// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "LinearRegex.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace Stria {

namespace {
namespace LinearRegexDetail {

constexpr uint32_t kNodeNone = 0xFFFFFFFFU;
constexpr uint32_t kRepeatInf = 0xFFFFFFFFU;
constexpr uint32_t kInvalidCp = 0xFFFFFFFFU;

constexpr size_t kMaxPatternLen = 65536U;
constexpr size_t kMaxNestingDepth = 64U;
constexpr size_t kMaxGroups = 64U;
constexpr size_t kMaxRepeat = 1000U;
constexpr size_t kMaxAstNodes = 16384U;
constexpr size_t kMaxInsts = 16384U;
constexpr size_t kMaxRanges = 16384U;
constexpr size_t kMaxCompileSteps = 65536U;

enum class RegexError : uint8_t {
    UnclosedGroup,
    UnmatchedParen,
    InvalidGroup,
    UnclosedClass,
    EmptyClass,
    InvalidRange,
    InvalidEscape,
    InvalidQuantifier,
    DanglingQuantifier,
    NestingTooDeep,
    PatternTooLarge,
    ProgramTooLarge,
    TooManyGroups,
    InvalidUtf8,
};

std::string regexErrorMessage(RegexError err)
{
    switch (err) {
    case RegexError::UnclosedGroup:
        return "unclosed group in regular expression";
    case RegexError::UnmatchedParen:
        return "unmatched closing parenthesis in regular expression";
    case RegexError::InvalidGroup:
        return "unsupported group syntax in regular expression";
    case RegexError::UnclosedClass:
        return "unclosed character class in regular expression";
    case RegexError::EmptyClass:
        return "empty character class in regular expression";
    case RegexError::InvalidRange:
        return "invalid character range in character class";
    case RegexError::InvalidEscape:
        return "invalid escape sequence in regular expression";
    case RegexError::InvalidQuantifier:
        return "invalid repetition quantifier in regular expression";
    case RegexError::DanglingQuantifier:
        return "quantifier has no repeatable target";
    case RegexError::NestingTooDeep:
        return "group nesting depth exceeds limit";
    case RegexError::PatternTooLarge:
        return "pattern length exceeds limit";
    case RegexError::ProgramTooLarge:
        return "compiled regular expression exceeds program size limit";
    case RegexError::TooManyGroups:
        return "capture group count exceeds limit";
    case RegexError::InvalidUtf8:
        return "pattern contains invalid UTF-8 bytes";
    }
    return "invalid regular expression";
}

struct Utf8DecodeResult
{
    bool ok = false;
    uint32_t codepoint = 0;
    size_t len = 0;
};

bool isContByte(uint8_t b)
{
    return b >= 0x80U && b <= 0xBFU;
}

Utf8DecodeResult decodeUtf8Next(std::string_view bytes, size_t offset)
{
    const size_t n = bytes.size();
    if (offset >= n) {
        return {};
    }
    const auto b0 = static_cast<uint8_t>(bytes[offset]);
    if (b0 <= 0x7FU) {
        return {true, static_cast<uint32_t>(b0), 1U};
    }
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
        if (offset + 1U >= n) {
            return {};
        }
        const auto b1 = static_cast<uint8_t>(bytes[offset + 1U]);
        if (!isContByte(b1)) {
            return {};
        }
        const uint32_t cp = (static_cast<uint32_t>(b0 & 0x1FU) << 6U) | static_cast<uint32_t>(b1 & 0x3FU);
        return {true, cp, 2U};
    }
    if (b0 >= 0xE0U && b0 <= 0xEFU) {
        if (offset + 2U >= n) {
            return {};
        }
        const auto b1 = static_cast<uint8_t>(bytes[offset + 1U]);
        const auto b2 = static_cast<uint8_t>(bytes[offset + 2U]);
        if (!isContByte(b2)) {
            return {};
        }
        if (b0 == 0xE0U) {
            if (b1 < 0xA0U || b1 > 0xBFU) {
                return {};
            }
        } else if (b0 == 0xEDU) {
            if (b1 < 0x80U || b1 > 0x9FU) {
                return {};
            }
        } else if (!isContByte(b1)) {
            return {};
        }
        const uint32_t cp = (static_cast<uint32_t>(b0 & 0x0FU) << 12U) | (static_cast<uint32_t>(b1 & 0x3FU) << 6U)
            | static_cast<uint32_t>(b2 & 0x3FU);
        return {true, cp, 3U};
    }
    if (b0 >= 0xF0U && b0 <= 0xF4U) {
        if (offset + 3U >= n) {
            return {};
        }
        const auto b1 = static_cast<uint8_t>(bytes[offset + 1U]);
        const auto b2 = static_cast<uint8_t>(bytes[offset + 2U]);
        const auto b3 = static_cast<uint8_t>(bytes[offset + 3U]);
        if (!isContByte(b2) || !isContByte(b3)) {
            return {};
        }
        if (b0 == 0xF0U) {
            if (b1 < 0x90U || b1 > 0xBFU) {
                return {};
            }
        } else if (b0 == 0xF4U) {
            if (b1 < 0x80U || b1 > 0x8FU) {
                return {};
            }
        } else if (!isContByte(b1)) {
            return {};
        }
        const uint32_t cp = (static_cast<uint32_t>(b0 & 0x07U) << 18U) | (static_cast<uint32_t>(b1 & 0x3FU) << 12U)
            | (static_cast<uint32_t>(b2 & 0x3FU) << 6U) | static_cast<uint32_t>(b3 & 0x3FU);
        return {true, cp, 4U};
    }
    return {};
}

struct StepChar
{
    uint32_t cp = kInvalidCp;
    size_t len = 1U;
};

StepChar decodeStep(std::string_view text, size_t pos)
{
    const Utf8DecodeResult dec = decodeUtf8Next(text, pos);
    if (dec.ok) {
        return {dec.codepoint, dec.len};
    }
    return {kInvalidCp, 1U};
}

bool isAsciiDigit(uint8_t b)
{
    return b >= static_cast<uint8_t>('0') && b <= static_cast<uint8_t>('9');
}

bool isWordByte(uint8_t b)
{
    return (b >= static_cast<uint8_t>('0') && b <= static_cast<uint8_t>('9'))
        || (b >= static_cast<uint8_t>('A') && b <= static_cast<uint8_t>('Z'))
        || (b >= static_cast<uint8_t>('a') && b <= static_cast<uint8_t>('z')) || b == static_cast<uint8_t>('_');
}

bool isWordBoundary(std::string_view text, size_t pos)
{
    const bool prevWord = pos > 0U && isWordByte(static_cast<uint8_t>(text[pos - 1U]));
    const bool nextWord = pos < text.size() && isWordByte(static_cast<uint8_t>(text[pos]));
    return prevWord != nextWord;
}

bool isEscapablePunct(uint8_t b)
{
    switch (static_cast<char>(b)) {
    case '\\':
    case '.':
    case '*':
    case '+':
    case '?':
    case '(':
    case ')':
    case '[':
    case ']':
    case '{':
    case '}':
    case '^':
    case '$':
    case '|':
    case '-':
    case '/':
        return true;
    default:
        return false;
    }
}

bool isShorthandEscape(uint8_t b)
{
    return b == 'd' || b == 'D' || b == 'w' || b == 'W' || b == 's' || b == 'S';
}

bool isQuantifierStart(uint8_t b)
{
    return b == '*' || b == '+' || b == '?' || b == '{';
}

std::expected<uint32_t, RegexError> hexVal(uint8_t b)
{
    if (b >= '0' && b <= '9') {
        return static_cast<uint32_t>(b - '0');
    }
    if (b >= 'a' && b <= 'f') {
        return static_cast<uint32_t>(b - 'a') + 10U;
    }
    if (b >= 'A' && b <= 'F') {
        return static_cast<uint32_t>(b - 'A') + 10U;
    }
    return std::unexpected(RegexError::InvalidEscape);
}

std::expected<uint32_t, RegexError> parseHex2(std::string_view pat, size_t& pos)
{
    if (pos + 2U > pat.size()) {
        return std::unexpected(RegexError::InvalidEscape);
    }
    const auto hi = hexVal(static_cast<uint8_t>(pat[pos]));
    if (!hi) {
        return std::unexpected(hi.error());
    }
    const auto lo = hexVal(static_cast<uint8_t>(pat[pos + 1U]));
    if (!lo) {
        return std::unexpected(lo.error());
    }
    pos += 2U;
    return (*hi << 4U) | *lo;
}

enum class AstKind : uint8_t {
    Empty,
    Char,
    Any,
    Class,
    AnchorStart,
    AnchorEnd,
    WordBound,
    NonWordBound,
    Concat,
    Alt,
    Repeat,
    Group,
};

struct AstNode
{
    AstKind kind = AstKind::Empty;
    uint32_t cp = 0;
    uint32_t aux = 0;
    bool flag = false;
    uint32_t firstChild = kNodeNone;
    uint32_t nextSibling = kNodeNone;
};

struct Parser
{
    std::vector<AstNode> nodes;
    size_t pos = 0;
    size_t numGroups = 1;
};

struct ClassAtom
{
    bool isSingle = false;
    uint32_t cp = 0;
    uint8_t shorthand = 0;
};

bool isAnchorKind(AstKind kind)
{
    return kind == AstKind::AnchorStart || kind == AstKind::AnchorEnd || kind == AstKind::WordBound
        || kind == AstKind::NonWordBound;
}

std::expected<uint32_t, RegexError> pushNode(Parser& p, const AstNode& node)
{
    if (p.nodes.size() >= kMaxAstNodes) {
        return std::unexpected(RegexError::ProgramTooLarge);
    }
    const auto id = static_cast<uint32_t>(p.nodes.size());
    p.nodes.push_back(node);
    return id;
}

std::expected<void, RegexError> pushRange(std::vector<LinearRegex::CharRange>& ranges, uint32_t lo, uint32_t hi)
{
    if (ranges.size() >= kMaxRanges) {
        return std::unexpected(RegexError::ProgramTooLarge);
    }
    ranges.push_back({lo, hi});
    return {};
}

std::expected<void, RegexError> pushShorthandRanges(std::vector<LinearRegex::CharRange>& ranges, uint8_t code)
{
    if (code == 'd') {
        return pushRange(ranges, 0x30U, 0x39U);
    }
    if (code == 'D') {
        if (auto r = pushRange(ranges, 0x00U, 0x2FU); !r) {
            return r;
        }
        return pushRange(ranges, 0x3AU, 0x10FFFFU);
    }
    if (code == 'w') {
        if (auto r = pushRange(ranges, 0x30U, 0x39U); !r) {
            return r;
        }
        if (auto r = pushRange(ranges, 0x41U, 0x5AU); !r) {
            return r;
        }
        if (auto r = pushRange(ranges, 0x5FU, 0x5FU); !r) {
            return r;
        }
        return pushRange(ranges, 0x61U, 0x7AU);
    }
    if (code == 'W') {
        if (auto r = pushRange(ranges, 0x00U, 0x2FU); !r) {
            return r;
        }
        if (auto r = pushRange(ranges, 0x3AU, 0x40U); !r) {
            return r;
        }
        if (auto r = pushRange(ranges, 0x5BU, 0x5EU); !r) {
            return r;
        }
        if (auto r = pushRange(ranges, 0x60U, 0x60U); !r) {
            return r;
        }
        return pushRange(ranges, 0x7BU, 0x10FFFFU);
    }
    if (code == 's') {
        if (auto r = pushRange(ranges, 0x09U, 0x0DU); !r) {
            return r;
        }
        return pushRange(ranges, 0x20U, 0x20U);
    }
    if (code == 'S') {
        if (auto r = pushRange(ranges, 0x00U, 0x08U); !r) {
            return r;
        }
        if (auto r = pushRange(ranges, 0x0EU, 0x1FU); !r) {
            return r;
        }
        return pushRange(ranges, 0x21U, 0x10FFFFU);
    }
    return std::unexpected(RegexError::InvalidEscape);
}

std::expected<ClassAtom, RegexError> parseClassAtom(std::string_view pat, size_t& pos)
{
    const size_t n = pat.size();
    if (pos >= n) {
        return std::unexpected(RegexError::UnclosedClass);
    }
    const auto ch = static_cast<uint8_t>(pat[pos]);
    if (ch == '\\') {
        ++pos;
        if (pos >= n) {
            return std::unexpected(RegexError::InvalidEscape);
        }
        const auto esc = static_cast<uint8_t>(pat[pos++]);
        if (esc == 'n') {
            return ClassAtom{true, 0x0AU, 0U};
        }
        if (esc == 'r') {
            return ClassAtom{true, 0x0DU, 0U};
        }
        if (esc == 't') {
            return ClassAtom{true, 0x09U, 0U};
        }
        if (esc == 'x') {
            const auto cp = parseHex2(pat, pos);
            if (!cp) {
                return std::unexpected(cp.error());
            }
            return ClassAtom{true, *cp, 0U};
        }
        if (isShorthandEscape(esc)) {
            return ClassAtom{false, 0U, esc};
        }
        if (isEscapablePunct(esc)) {
            return ClassAtom{true, static_cast<uint32_t>(esc), 0U};
        }
        return std::unexpected(RegexError::InvalidEscape);
    }
    const Utf8DecodeResult dec = decodeUtf8Next(pat, pos);
    if (!dec.ok) {
        return std::unexpected(RegexError::InvalidUtf8);
    }
    pos += dec.len;
    return ClassAtom{true, dec.codepoint, 0U};
}

std::expected<uint32_t, RegexError> parseClass(std::string_view pat, Parser& p,
                                               std::vector<LinearRegex::CharRange>& ranges)
{
    const size_t n = pat.size();
    ++p.pos; // '['
    if (p.pos >= n) {
        return std::unexpected(RegexError::UnclosedClass);
    }
    bool negated = false;
    if (pat[p.pos] == '^') {
        negated = true;
        ++p.pos;
        if (p.pos >= n) {
            return std::unexpected(RegexError::UnclosedClass);
        }
    }
    if (pat[p.pos] == ']') {
        return std::unexpected(RegexError::EmptyClass);
    }

    const size_t rangeStart = ranges.size();
    while (true) {
        if (p.pos >= n) {
            return std::unexpected(RegexError::UnclosedClass);
        }
        if (pat[p.pos] == ']') {
            ++p.pos;
            break;
        }
        const auto first = parseClassAtom(pat, p.pos);
        if (!first) {
            return std::unexpected(first.error());
        }
        if (!first->isSingle) {
            if (p.pos < n && pat[p.pos] == '-' && (p.pos + 1U) < n && pat[p.pos + 1U] != ']') {
                return std::unexpected(RegexError::InvalidRange);
            }
            if (auto r = pushShorthandRanges(ranges, first->shorthand); !r) {
                return std::unexpected(r.error());
            }
        } else {
            if (p.pos < n && pat[p.pos] == '-' && (p.pos + 1U) < n && pat[p.pos + 1U] != ']') {
                ++p.pos;
                const auto second = parseClassAtom(pat, p.pos);
                if (!second) {
                    return std::unexpected(second.error());
                }
                if (!second->isSingle || first->cp > second->cp) {
                    return std::unexpected(RegexError::InvalidRange);
                }
                if (auto r = pushRange(ranges, first->cp, second->cp); !r) {
                    return std::unexpected(r.error());
                }
            } else {
                if (auto r = pushRange(ranges, first->cp, first->cp); !r) {
                    return std::unexpected(r.error());
                }
            }
        }
    }

    const size_t rangeLen = ranges.size() - rangeStart;
    if (rangeLen == 0U) {
        return std::unexpected(RegexError::EmptyClass);
    }
    return pushNode(p,
                    AstNode{AstKind::Class, static_cast<uint32_t>(rangeStart), static_cast<uint32_t>(rangeLen), negated,
                            kNodeNone, kNodeNone});
}

std::expected<uint32_t, RegexError> parseEscapeAtom(std::string_view pat, Parser& p,
                                                    std::vector<LinearRegex::CharRange>& ranges)
{
    const size_t n = pat.size();
    ++p.pos; // '\\'
    if (p.pos >= n) {
        return std::unexpected(RegexError::InvalidEscape);
    }
    const auto esc = static_cast<uint8_t>(pat[p.pos++]);
    if (esc == 'n') {
        return pushNode(p, AstNode{AstKind::Char, 0x0AU, 0U, false, kNodeNone, kNodeNone});
    }
    if (esc == 'r') {
        return pushNode(p, AstNode{AstKind::Char, 0x0DU, 0U, false, kNodeNone, kNodeNone});
    }
    if (esc == 't') {
        return pushNode(p, AstNode{AstKind::Char, 0x09U, 0U, false, kNodeNone, kNodeNone});
    }
    if (esc == 'x') {
        const auto cp = parseHex2(pat, p.pos);
        if (!cp) {
            return std::unexpected(cp.error());
        }
        return pushNode(p, AstNode{AstKind::Char, *cp, 0U, false, kNodeNone, kNodeNone});
    }
    if (esc == 'b') {
        return pushNode(p, AstNode{AstKind::WordBound, 0U, 0U, false, kNodeNone, kNodeNone});
    }
    if (esc == 'B') {
        return pushNode(p, AstNode{AstKind::NonWordBound, 0U, 0U, false, kNodeNone, kNodeNone});
    }
    if (isShorthandEscape(esc)) {
        const size_t rangeStart = ranges.size();
        if (auto r = pushShorthandRanges(ranges, esc); !r) {
            return std::unexpected(r.error());
        }
        const size_t rangeLen = ranges.size() - rangeStart;
        return pushNode(p,
                        AstNode{AstKind::Class, static_cast<uint32_t>(rangeStart), static_cast<uint32_t>(rangeLen),
                                false, kNodeNone, kNodeNone});
    }
    if (isEscapablePunct(esc)) {
        return pushNode(p, AstNode{AstKind::Char, static_cast<uint32_t>(esc), 0U, false, kNodeNone, kNodeNone});
    }
    return std::unexpected(RegexError::InvalidEscape);
}

std::expected<size_t, RegexError> parseRepeatUint(std::string_view pat, size_t& pos)
{
    const size_t n = pat.size();
    if (pos >= n || !isAsciiDigit(static_cast<uint8_t>(pat[pos]))) {
        return std::unexpected(RegexError::InvalidQuantifier);
    }
    size_t val = 0;
    while (pos < n && isAsciiDigit(static_cast<uint8_t>(pat[pos]))) {
        const auto d = static_cast<size_t>(pat[pos] - '0');
        if (val > kMaxRepeat) {
            return std::unexpected(RegexError::InvalidQuantifier);
        }
        val = (val * 10U) + d;
        if (val > kMaxRepeat) {
            return std::unexpected(RegexError::InvalidQuantifier);
        }
        ++pos;
    }
    return val;
}

std::expected<std::pair<uint32_t, uint32_t>, RegexError> parseBraceQuantifier(std::string_view pat, size_t& pos)
{
    const size_t n = pat.size();
    ++pos; // '{'
    const auto minRep = parseRepeatUint(pat, pos);
    if (!minRep) {
        return std::unexpected(minRep.error());
    }
    if (pos >= n) {
        return std::unexpected(RegexError::InvalidQuantifier);
    }
    if (pat[pos] == '}') {
        ++pos;
        return std::pair<uint32_t, uint32_t>{static_cast<uint32_t>(*minRep), static_cast<uint32_t>(*minRep)};
    }
    if (pat[pos] != ',') {
        return std::unexpected(RegexError::InvalidQuantifier);
    }
    ++pos;
    if (pos >= n) {
        return std::unexpected(RegexError::InvalidQuantifier);
    }
    if (pat[pos] == '}') {
        ++pos;
        return std::pair<uint32_t, uint32_t>{static_cast<uint32_t>(*minRep), kRepeatInf};
    }
    const auto maxRep = parseRepeatUint(pat, pos);
    if (!maxRep) {
        return std::unexpected(maxRep.error());
    }
    if (pos >= n || pat[pos] != '}') {
        return std::unexpected(RegexError::InvalidQuantifier);
    }
    ++pos;
    if (*maxRep < *minRep) {
        return std::unexpected(RegexError::InvalidQuantifier);
    }
    return std::pair<uint32_t, uint32_t>{static_cast<uint32_t>(*minRep), static_cast<uint32_t>(*maxRep)};
}

std::expected<uint32_t, RegexError> parseExpr(std::string_view pat, Parser& p,
                                              std::vector<LinearRegex::CharRange>& ranges, size_t depth);

std::expected<uint32_t, RegexError> parseAtom(std::string_view pat, Parser& p,
                                              std::vector<LinearRegex::CharRange>& ranges, size_t depth)
{
    const size_t n = pat.size();
    const auto ch = static_cast<uint8_t>(pat[p.pos]);
    if (ch == '(') {
        if (depth >= kMaxNestingDepth) {
            return std::unexpected(RegexError::NestingTooDeep);
        }
        ++p.pos;
        bool capturing = true;
        size_t groupIdx = 0;
        if (p.pos < n && pat[p.pos] == '?') {
            if ((p.pos + 1U) < n && pat[p.pos + 1U] == ':') {
                capturing = false;
                p.pos += 2U;
            } else {
                return std::unexpected(RegexError::InvalidGroup);
            }
        } else {
            if (p.numGroups >= kMaxGroups) {
                return std::unexpected(RegexError::TooManyGroups);
            }
            groupIdx = p.numGroups++;
        }
        const auto inner = parseExpr(pat, p, ranges, depth + 1U);
        if (!inner) {
            return std::unexpected(inner.error());
        }
        if (p.pos >= n || pat[p.pos] != ')') {
            return std::unexpected(RegexError::UnclosedGroup);
        }
        ++p.pos;
        return pushNode(
            p, AstNode{AstKind::Group, capturing ? static_cast<uint32_t>(groupIdx) : 0U, 0U, false, *inner, kNodeNone});
    }
    if (ch == '[') {
        return parseClass(pat, p, ranges);
    }
    if (ch == '.') {
        ++p.pos;
        return pushNode(p, AstNode{AstKind::Any, 0U, 0U, false, kNodeNone, kNodeNone});
    }
    if (ch == '^') {
        ++p.pos;
        return pushNode(p, AstNode{AstKind::AnchorStart, 0U, 0U, false, kNodeNone, kNodeNone});
    }
    if (ch == '$') {
        ++p.pos;
        return pushNode(p, AstNode{AstKind::AnchorEnd, 0U, 0U, false, kNodeNone, kNodeNone});
    }
    if (ch == '\\') {
        return parseEscapeAtom(pat, p, ranges);
    }
    if (isQuantifierStart(ch)) {
        return std::unexpected(RegexError::DanglingQuantifier);
    }
    const Utf8DecodeResult dec = decodeUtf8Next(pat, p.pos);
    if (!dec.ok) {
        return std::unexpected(RegexError::InvalidUtf8);
    }
    p.pos += dec.len;
    return pushNode(p, AstNode{AstKind::Char, dec.codepoint, 0U, false, kNodeNone, kNodeNone});
}

std::expected<uint32_t, RegexError> parsePiece(std::string_view pat, Parser& p,
                                               std::vector<LinearRegex::CharRange>& ranges, size_t depth)
{
    const size_t n = pat.size();
    const auto atom = parseAtom(pat, p, ranges, depth);
    if (!atom) {
        return std::unexpected(atom.error());
    }
    if (p.pos >= n) {
        return *atom;
    }
    const auto q = static_cast<uint8_t>(pat[p.pos]);
    if (!isQuantifierStart(q)) {
        return *atom;
    }
    if (isAnchorKind(p.nodes[*atom].kind)) {
        return std::unexpected(RegexError::DanglingQuantifier);
    }

    uint32_t minRep = 0;
    uint32_t maxRep = 0;
    if (q == '*') {
        ++p.pos;
        minRep = 0U;
        maxRep = kRepeatInf;
    } else if (q == '+') {
        ++p.pos;
        minRep = 1U;
        maxRep = kRepeatInf;
    } else if (q == '?') {
        ++p.pos;
        minRep = 0U;
        maxRep = 1U;
    } else {
        const auto bounds = parseBraceQuantifier(pat, p.pos);
        if (!bounds) {
            return std::unexpected(bounds.error());
        }
        minRep = bounds->first;
        maxRep = bounds->second;
    }

    bool greedy = true;
    if (p.pos < n && pat[p.pos] == '?') {
        greedy = false;
        ++p.pos;
    }
    if (p.pos < n && isQuantifierStart(static_cast<uint8_t>(pat[p.pos]))) {
        return std::unexpected(RegexError::DanglingQuantifier);
    }
    return pushNode(p, AstNode{AstKind::Repeat, minRep, maxRep, greedy, *atom, kNodeNone});
}

std::expected<uint32_t, RegexError> parseBranch(std::string_view pat, Parser& p,
                                                std::vector<LinearRegex::CharRange>& ranges, size_t depth)
{
    const size_t n = pat.size();
    uint32_t head = kNodeNone;
    uint32_t tail = kNodeNone;
    size_t count = 0;
    while (p.pos < n) {
        const char ch = pat[p.pos];
        if (ch == '|' || ch == ')') {
            break;
        }
        const auto piece = parsePiece(pat, p, ranges, depth);
        if (!piece) {
            return std::unexpected(piece.error());
        }
        if (head == kNodeNone) {
            head = *piece;
            tail = *piece;
        } else {
            p.nodes[tail].nextSibling = *piece;
            tail = *piece;
        }
        ++count;
    }
    if (count == 0U) {
        return pushNode(p, AstNode{AstKind::Empty, 0U, 0U, false, kNodeNone, kNodeNone});
    }
    if (count == 1U) {
        return head;
    }
    return pushNode(p, AstNode{AstKind::Concat, 0U, 0U, false, head, kNodeNone});
}

std::expected<uint32_t, RegexError> parseExpr(std::string_view pat, Parser& p,
                                              std::vector<LinearRegex::CharRange>& ranges, size_t depth)
{
    const size_t n = pat.size();
    const auto first = parseBranch(pat, p, ranges, depth);
    if (!first) {
        return std::unexpected(first.error());
    }
    if (p.pos >= n || pat[p.pos] != '|') {
        return *first;
    }
    const uint32_t head = *first;
    uint32_t tail = *first;
    while (p.pos < n && pat[p.pos] == '|') {
        ++p.pos;
        const auto branch = parseBranch(pat, p, ranges, depth);
        if (!branch) {
            return std::unexpected(branch.error());
        }
        p.nodes[tail].nextSibling = *branch;
        tail = *branch;
    }
    return pushNode(p, AstNode{AstKind::Alt, 0U, 0U, false, head, kNodeNone});
}

std::expected<uint32_t, RegexError> emitInst(std::vector<LinearRegex::Inst>& insts, const LinearRegex::Inst& inst)
{
    if (insts.size() >= kMaxInsts) {
        return std::unexpected(RegexError::ProgramTooLarge);
    }
    const auto pc = static_cast<uint32_t>(insts.size());
    insts.push_back(inst);
    return pc;
}

std::expected<void, RegexError> tickCompileStep(size_t& steps)
{
    if (steps >= kMaxCompileSteps) {
        return std::unexpected(RegexError::ProgramTooLarge);
    }
    ++steps;
    return {};
}

std::expected<void, RegexError> compileNode(const std::vector<AstNode>& nodes, uint32_t nodeId,
                                            std::vector<LinearRegex::Inst>& insts, size_t& steps)
{
    if (auto t = tickCompileStep(steps); !t) {
        return t;
    }
    const AstNode& node = nodes[nodeId];
    switch (node.kind) {
    case AstKind::Empty:
        return {};
    case AstKind::Char:
        if (auto r = emitInst(insts, {LinearRegex::InstKind::Char, node.cp, 0U}); !r) {
            return std::unexpected(r.error());
        }
        return {};
    case AstKind::Any:
        if (auto r = emitInst(insts, {LinearRegex::InstKind::Any, 0U, 0U}); !r) {
            return std::unexpected(r.error());
        }
        return {};
    case AstKind::Class: {
        const auto kind = node.flag ? LinearRegex::InstKind::NegClass : LinearRegex::InstKind::Class;
        if (auto r = emitInst(insts, {kind, node.cp, node.aux}); !r) {
            return std::unexpected(r.error());
        }
        return {};
    }
    case AstKind::AnchorStart:
        if (auto r = emitInst(insts, {LinearRegex::InstKind::AssertStart, 0U, 0U}); !r) {
            return std::unexpected(r.error());
        }
        return {};
    case AstKind::AnchorEnd:
        if (auto r = emitInst(insts, {LinearRegex::InstKind::AssertEnd, 0U, 0U}); !r) {
            return std::unexpected(r.error());
        }
        return {};
    case AstKind::WordBound:
        if (auto r = emitInst(insts, {LinearRegex::InstKind::AssertWord, 0U, 0U}); !r) {
            return std::unexpected(r.error());
        }
        return {};
    case AstKind::NonWordBound:
        if (auto r = emitInst(insts, {LinearRegex::InstKind::AssertNonWord, 0U, 0U}); !r) {
            return std::unexpected(r.error());
        }
        return {};
    case AstKind::Concat: {
        uint32_t cur = node.firstChild;
        while (cur != kNodeNone) {
            if (auto r = compileNode(nodes, cur, insts, steps); !r) {
                return r;
            }
            cur = nodes[cur].nextSibling;
        }
        return {};
    }
    case AstKind::Alt: {
        std::vector<uint32_t> jumpPatches;
        uint32_t cur = node.firstChild;
        while (cur != kNodeNone) {
            const uint32_t next = nodes[cur].nextSibling;
            if (next != kNodeNone) {
                const auto splitPc = emitInst(insts, {LinearRegex::InstKind::Split, 0U, 0U});
                if (!splitPc) {
                    return std::unexpected(splitPc.error());
                }
                const auto leftPc = static_cast<uint32_t>(insts.size());
                if (auto r = compileNode(nodes, cur, insts, steps); !r) {
                    return r;
                }
                const auto jmpPc = emitInst(insts, {LinearRegex::InstKind::Jump, 0U, 0U});
                if (!jmpPc) {
                    return std::unexpected(jmpPc.error());
                }
                jumpPatches.push_back(*jmpPc);
                const auto rightPc = static_cast<uint32_t>(insts.size());
                insts[*splitPc].a = leftPc;
                insts[*splitPc].b = rightPc;
            } else {
                if (auto r = compileNode(nodes, cur, insts, steps); !r) {
                    return r;
                }
            }
            cur = next;
        }
        const auto endPc = static_cast<uint32_t>(insts.size());
        for (uint32_t jp : jumpPatches) {
            insts[jp].a = endPc;
        }
        return {};
    }
    case AstKind::Group: {
        if (node.cp > 0U) {
            const uint32_t openSlot = node.cp * 2U;
            const uint32_t closeSlot = openSlot + 1U;
            if (auto r = emitInst(insts, {LinearRegex::InstKind::Save, openSlot, 0U}); !r) {
                return std::unexpected(r.error());
            }
            if (auto r = compileNode(nodes, node.firstChild, insts, steps); !r) {
                return r;
            }
            if (auto r = emitInst(insts, {LinearRegex::InstKind::Save, closeSlot, 0U}); !r) {
                return std::unexpected(r.error());
            }
        } else {
            if (auto r = compileNode(nodes, node.firstChild, insts, steps); !r) {
                return r;
            }
        }
        return {};
    }
    case AstKind::Repeat: {
        const uint32_t child = node.firstChild;
        const size_t minRep = node.cp;
        const bool greedy = node.flag;
        if (node.aux == kRepeatInf) {
            if (minRep == 0U) {
                const auto splitPc = emitInst(insts, {LinearRegex::InstKind::Split, 0U, 0U});
                if (!splitPc) {
                    return std::unexpected(splitPc.error());
                }
                const auto bodyPc = static_cast<uint32_t>(insts.size());
                if (auto r = compileNode(nodes, child, insts, steps); !r) {
                    return r;
                }
                if (auto r = emitInst(insts, {LinearRegex::InstKind::Jump, *splitPc, 0U}); !r) {
                    return std::unexpected(r.error());
                }
                const auto endPc = static_cast<uint32_t>(insts.size());
                insts[*splitPc].a = greedy ? bodyPc : endPc;
                insts[*splitPc].b = greedy ? endPc : bodyPc;
            } else {
                for (size_t i = 0; i + 1U < minRep; ++i) {
                    if (auto t = tickCompileStep(steps); !t) {
                        return t;
                    }
                    if (auto r = compileNode(nodes, child, insts, steps); !r) {
                        return r;
                    }
                }
                const auto bodyPc = static_cast<uint32_t>(insts.size());
                if (auto r = compileNode(nodes, child, insts, steps); !r) {
                    return r;
                }
                const auto splitPc = emitInst(insts, {LinearRegex::InstKind::Split, 0U, 0U});
                if (!splitPc) {
                    return std::unexpected(splitPc.error());
                }
                const auto endPc = static_cast<uint32_t>(insts.size());
                insts[*splitPc].a = greedy ? bodyPc : endPc;
                insts[*splitPc].b = greedy ? endPc : bodyPc;
            }
        } else {
            const size_t maxRep = node.aux;
            for (size_t i = 0; i < minRep; ++i) {
                if (auto t = tickCompileStep(steps); !t) {
                    return t;
                }
                if (auto r = compileNode(nodes, child, insts, steps); !r) {
                    return r;
                }
            }
            const size_t optCount = maxRep - minRep;
            if (optCount > 0U) {
                std::vector<uint32_t> splitPatches;
                splitPatches.reserve(optCount);
                for (size_t i = 0; i < optCount; ++i) {
                    if (auto t = tickCompileStep(steps); !t) {
                        return t;
                    }
                    const auto splitPc = emitInst(insts, {LinearRegex::InstKind::Split, 0U, 0U});
                    if (!splitPc) {
                        return std::unexpected(splitPc.error());
                    }
                    const auto bodyPc = static_cast<uint32_t>(insts.size());
                    if (greedy) {
                        insts[*splitPc].a = bodyPc;
                    } else {
                        insts[*splitPc].b = bodyPc;
                    }
                    splitPatches.push_back(*splitPc);
                    if (auto r = compileNode(nodes, child, insts, steps); !r) {
                        return r;
                    }
                }
                const auto endPc = static_cast<uint32_t>(insts.size());
                for (uint32_t sp : splitPatches) {
                    if (greedy) {
                        insts[sp].b = endPc;
                    } else {
                        insts[sp].a = endPc;
                    }
                }
            }
        }
        return {};
    }
    }
    return {};
}

void nextGen(uint32_t& gen, std::vector<uint32_t>& visited)
{
    if (gen == std::numeric_limits<uint32_t>::max()) {
        std::fill(visited.begin(), visited.end(), 0U);
        gen = 1U;
    } else {
        ++gen;
    }
}

struct FindThread
{
    uint32_t pc = 0;
    size_t start = 0;
};

} // namespace LinearRegexDetail
} // namespace

ParsedFilterPattern parseFilterPattern(std::string_view raw, bool forceRegex)
{
    if (forceRegex) {
        return {std::string(raw), true};
    }
    if (raw.size() >= 3U && raw.front() == '/' && raw.back() == '/') {
        return {std::string(raw.substr(1U, raw.size() - 2U)), true};
    }
    return {std::string(raw), false};
}

std::expected<LinearRegex, std::string> LinearRegex::compile(std::string_view pattern)
{
    if (pattern.size() > LinearRegexDetail::kMaxPatternLen) {
        return std::unexpected(LinearRegexDetail::regexErrorMessage(LinearRegexDetail::RegexError::PatternTooLarge));
    }
    LinearRegexDetail::Parser p;
    std::vector<CharRange> ranges;
    const auto root = LinearRegexDetail::parseExpr(pattern, p, ranges, 0U);
    if (!root) {
        return std::unexpected(LinearRegexDetail::regexErrorMessage(root.error()));
    }
    if (p.pos < pattern.size()) {
        if (pattern[p.pos] == ')') {
            return std::unexpected(LinearRegexDetail::regexErrorMessage(LinearRegexDetail::RegexError::UnmatchedParen));
        }
        return std::unexpected(LinearRegexDetail::regexErrorMessage(LinearRegexDetail::RegexError::InvalidGroup));
    }

    std::vector<Inst> insts;
    size_t steps = 0;
    if (auto r = LinearRegexDetail::emitInst(insts, {InstKind::Save, 0U, 0U}); !r) {
        return std::unexpected(LinearRegexDetail::regexErrorMessage(r.error()));
    }
    if (auto r = LinearRegexDetail::compileNode(p.nodes, *root, insts, steps); !r) {
        return std::unexpected(LinearRegexDetail::regexErrorMessage(r.error()));
    }
    if (auto r = LinearRegexDetail::emitInst(insts, {InstKind::Save, 1U, 0U}); !r) {
        return std::unexpected(LinearRegexDetail::regexErrorMessage(r.error()));
    }
    if (auto r = LinearRegexDetail::emitInst(insts, {InstKind::Match, 0U, 0U}); !r) {
        return std::unexpected(LinearRegexDetail::regexErrorMessage(r.error()));
    }

    LinearRegex re;
    re.m_insts = std::move(insts);
    re.m_ranges = std::move(ranges);
    return re;
}

bool LinearRegex::classMatches(uint32_t rangeStart, uint32_t rangeLen, uint32_t cp) const
{
    const size_t start = rangeStart;
    const size_t end = start + rangeLen;
    for (size_t i = start; i < end; ++i) {
        if (cp >= m_ranges[i].lo && cp <= m_ranges[i].hi) {
            return true;
        }
    }
    return false;
}

bool LinearRegex::instMatchesCp(const Inst& inst, uint32_t cp) const
{
    if (cp == LinearRegexDetail::kInvalidCp) {
        return false;
    }
    switch (inst.kind) {
    case InstKind::Char:
        return cp == inst.a;
    case InstKind::Any:
        return cp != 0x0AU;
    case InstKind::Class:
        return classMatches(inst.a, inst.b, cp);
    case InstKind::NegClass:
        return !classMatches(inst.a, inst.b, cp);
    default:
        return false;
    }
}

bool LinearRegex::isMatch(std::string_view text) const
{
    if (m_insts.empty()) {
        return false;
    }
    const size_t numInsts = m_insts.size();
    const size_t textLen = text.size();
    std::vector<uint32_t> visited(numInsts, 0U);
    std::vector<uint32_t> stack;
    stack.reserve(numInsts);
    std::vector<uint32_t> listA;
    listA.reserve(numInsts);
    std::vector<uint32_t> listB;
    listB.reserve(numInsts);

    auto addThread = [&](uint32_t startPc, size_t pos, uint32_t gen, std::vector<uint32_t>& out) -> bool {
        stack.clear();
        stack.push_back(startPc);
        while (!stack.empty()) {
            const uint32_t pc = stack.back();
            stack.pop_back();
            if (visited[pc] == gen) {
                continue;
            }
            visited[pc] = gen;
            const Inst& inst = m_insts[pc];
            switch (inst.kind) {
            case InstKind::Jump:
                stack.push_back(inst.a);
                break;
            case InstKind::Split:
                stack.push_back(inst.b);
                stack.push_back(inst.a);
                break;
            case InstKind::Save:
                stack.push_back(pc + 1U);
                break;
            case InstKind::AssertStart:
                if (pos == 0U) {
                    stack.push_back(pc + 1U);
                }
                break;
            case InstKind::AssertEnd:
                if (pos == textLen) {
                    stack.push_back(pc + 1U);
                }
                break;
            case InstKind::AssertWord:
                if (LinearRegexDetail::isWordBoundary(text, pos)) {
                    stack.push_back(pc + 1U);
                }
                break;
            case InstKind::AssertNonWord:
                if (!LinearRegexDetail::isWordBoundary(text, pos)) {
                    stack.push_back(pc + 1U);
                }
                break;
            case InstKind::Match:
                return true;
            default:
                out.push_back(pc);
                break;
            }
        }
        return false;
    };

    bool useA = true;
    uint32_t gen = 1U;
    size_t pos = 0;

    while (true) {
        auto& cur = useA ? listA : listB;
        auto& next = useA ? listB : listA;
        if (addThread(0U, pos, gen, cur)) {
            return true;
        }
        if (pos >= textLen) {
            return false;
        }
        const LinearRegexDetail::StepChar step = LinearRegexDetail::decodeStep(text, pos);
        const size_t nextPos = pos + step.len;
        LinearRegexDetail::nextGen(gen, visited);
        next.clear();
        for (uint32_t pc : cur) {
            if (instMatchesCp(m_insts[pc], step.cp)) {
                if (addThread(pc + 1U, nextPos, gen, next)) {
                    return true;
                }
            }
        }
        useA = !useA;
        pos = nextPos;
    }
}

std::optional<RegexMatch> LinearRegex::find(std::string_view text) const
{
    if (m_insts.empty()) {
        return std::nullopt;
    }
    const size_t numInsts = m_insts.size();
    const size_t textLen = text.size();
    std::vector<uint32_t> visited(numInsts, 0U);
    std::vector<uint32_t> stack;
    stack.reserve(numInsts);
    std::vector<LinearRegexDetail::FindThread> listA;
    listA.reserve(numInsts);
    std::vector<LinearRegexDetail::FindThread> listB;
    listB.reserve(numInsts);

    auto addFindThread = [&](uint32_t startPc, size_t matchStart, size_t pos, uint32_t gen,
                             std::vector<LinearRegexDetail::FindThread>& out) {
        stack.clear();
        stack.push_back(startPc);
        while (!stack.empty()) {
            const uint32_t pc = stack.back();
            stack.pop_back();
            if (visited[pc] == gen) {
                continue;
            }
            visited[pc] = gen;
            const Inst& inst = m_insts[pc];
            switch (inst.kind) {
            case InstKind::Jump:
                stack.push_back(inst.a);
                break;
            case InstKind::Split:
                stack.push_back(inst.b);
                stack.push_back(inst.a);
                break;
            case InstKind::Save:
                stack.push_back(pc + 1U);
                break;
            case InstKind::AssertStart:
                if (pos == 0U) {
                    stack.push_back(pc + 1U);
                }
                break;
            case InstKind::AssertEnd:
                if (pos == textLen) {
                    stack.push_back(pc + 1U);
                }
                break;
            case InstKind::AssertWord:
                if (LinearRegexDetail::isWordBoundary(text, pos)) {
                    stack.push_back(pc + 1U);
                }
                break;
            case InstKind::AssertNonWord:
                if (!LinearRegexDetail::isWordBoundary(text, pos)) {
                    stack.push_back(pc + 1U);
                }
                break;
            default:
                out.push_back({pc, matchStart});
                break;
            }
        }
    };

    bool useA = true;
    uint32_t gen = 1U;
    bool matched = false;
    size_t bestStart = 0;
    size_t bestEnd = 0;
    size_t pos = 0;

    while (true) {
        auto& cur = useA ? listA : listB;
        auto& next = useA ? listB : listA;
        if (!matched) {
            addFindThread(0U, pos, pos, gen, cur);
        }
        if (pos >= textLen) {
            for (const LinearRegexDetail::FindThread& t : cur) {
                if (m_insts[t.pc].kind == InstKind::Match) {
                    matched = true;
                    bestStart = t.start;
                    bestEnd = pos;
                    break;
                }
            }
            break;
        }
        const LinearRegexDetail::StepChar step = LinearRegexDetail::decodeStep(text, pos);
        const size_t nextPos = pos + step.len;
        LinearRegexDetail::nextGen(gen, visited);
        next.clear();
        for (const LinearRegexDetail::FindThread& t : cur) {
            const Inst& inst = m_insts[t.pc];
            if (inst.kind == InstKind::Match) {
                matched = true;
                bestStart = t.start;
                bestEnd = pos;
                break;
            }
            if (instMatchesCp(inst, step.cp)) {
                addFindThread(t.pc + 1U, t.start, nextPos, gen, next);
            }
        }
        useA = !useA;
        if (matched && next.empty()) {
            break;
        }
        pos = nextPos;
    }

    if (matched) {
        return RegexMatch{bestStart, bestEnd};
    }
    return std::nullopt;
}

} // namespace Stria
