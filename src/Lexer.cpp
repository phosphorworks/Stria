// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Lexer.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <limits>
#include <utility>

namespace Stria {

namespace {

bool isIdentStart(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool isIdentCont(char c)
{
    return isIdentStart(c) || (c >= '0' && c <= '9');
}

bool isDigit(char c)
{
    return c >= '0' && c <= '9';
}

bool isHexDigit(char c)
{
    return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

int hexDigitValue(char c)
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

enum class SuffixKind : uint8_t {
    Invalid,
    Int,
    Float,
};

SuffixKind classifyNumSuffix(std::string_view s)
{
    if (s == "f32" || s == "f64") {
        return SuffixKind::Float;
    }
    if (s == "usize" || s == "isize" || s == "u128" || s == "i128" || s == "i8" || s == "i16" || s == "i32"
        || s == "i64") {
        return SuffixKind::Int;
    }
    if (s.size() >= 2 && s.size() <= 3 && s[0] == 'u' && s[1] != '0') {
        uint32_t bits = 0;
        for (size_t i = 1; i < s.size(); ++i) {
            if (!isDigit(s[i])) {
                return SuffixKind::Invalid;
            }
            bits = (bits * 10U) + static_cast<uint32_t>(s[i] - '0');
        }
        if (bits >= 1 && bits <= 64) {
            return SuffixKind::Int;
        }
    }
    return SuffixKind::Invalid;
}

struct KeywordEntry
{
    std::string_view text;
    TokenKind kind;
};

// Canonical reserved keyword table sorted by (length, text).
// Both `classifyKeyword()` and `allKeywords()` derive directly from this array.
constexpr std::array<KeywordEntry, 60> kKeywordEntries = {{
    {"as", TokenKind::KwAs},
    {"fn", TokenKind::KwFn},
    {"if", TokenKind::KwIf},
    {"in", TokenKind::KwIn},
    {"or", TokenKind::KwOr},
    {"and", TokenKind::KwAnd},
    {"cap", TokenKind::KwCap},
    {"err", TokenKind::KwErr},
    {"for", TokenKind::KwFor},
    {"let", TokenKind::KwLet},
    {"mut", TokenKind::KwMut},
    {"own", TokenKind::KwOwn},
    {"par", TokenKind::KwPar},
    {"pub", TokenKind::KwPub},
    {"var", TokenKind::KwVar},
    {"cold", TokenKind::KwCold},
    {"else", TokenKind::KwElse},
    {"enum", TokenKind::KwEnum},
    {"fail", TokenKind::KwFail},
    {"impl", TokenKind::KwImpl},
    {"loop", TokenKind::KwLoop},
    {"move", TokenKind::KwMove},
    {"once", TokenKind::KwOnce},
    {"race", TokenKind::KwRace},
    {"test", TokenKind::KwTest},
    {"true", TokenKind::KwTrue},
    {"type", TokenKind::KwType},
    {"view", TokenKind::KwView},
    {"with", TokenKind::KwWith},
    {"break", TokenKind::KwBreak},
    {"catch", TokenKind::KwCatch},
    {"const", TokenKind::KwConst},
    {"defer", TokenKind::KwDefer},
    {"fails", TokenKind::KwFails},
    {"false", TokenKind::KwFalse},
    {"inout", TokenKind::KwInout},
    {"match", TokenKind::KwMatch},
    {"needs", TokenKind::KwNeeds},
    {"scope", TokenKind::KwScope},
    {"table", TokenKind::KwTable},
    {"trait", TokenKind::KwTrait},
    {"trust", TokenKind::KwTrust},
    {"capset", TokenKind::KwCapset},
    {"import", TokenKind::KwImport},
    {"linear", TokenKind::KwLinear},
    {"module", TokenKind::KwModule},
    {"return", TokenKind::KwReturn},
    {"struct", TokenKind::KwStruct},
    {"zeroed", TokenKind::KwZeroed},
    {"cimport", TokenKind::KwCImport},
    {"ensures", TokenKind::KwEnsures},
    {"overlay", TokenKind::KwOverlay},
    {"upgrade", TokenKind::KwUpgrade},
    {"continue", TokenKind::KwContinue},
    {"distinct", TokenKind::KwDistinct},
    {"errdefer", TokenKind::KwErrDefer},
    {"requires", TokenKind::KwRequires},
    {"cppimport", TokenKind::KwCppImport},
    {"independent", TokenKind::KwIndependent},
    {"weak_section", TokenKind::KwWeakSection},
}};

constexpr size_t kMaxKeywordLen = 12;

consteval bool validateKeywordEntries()
{
    for (size_t i = 0; i < kKeywordEntries.size(); ++i) {
        if (kKeywordEntries[i].text.size() < 2U || kKeywordEntries[i].text.size() > kMaxKeywordLen) {
            return false;
        }
        if (i > 0U) {
            const auto prev = kKeywordEntries[i - 1U].text;
            const auto cur = kKeywordEntries[i].text;
            if (prev.size() > cur.size() || (prev.size() == cur.size() && prev >= cur)) {
                return false;
            }
        }
    }
    return true;
}

static_assert(validateKeywordEntries(), "kKeywordEntries must be strictly ordered by (length, text)");

consteval std::array<std::string_view, kKeywordEntries.size()> makeKeywordTexts()
{
    std::array<std::string_view, kKeywordEntries.size()> out{};
    for (size_t i = 0; i < kKeywordEntries.size(); ++i) {
        out[i] = kKeywordEntries[i].text;
    }
    return out;
}

constexpr auto kKeywordTexts = makeKeywordTexts();

consteval std::array<std::pair<size_t, size_t>, kMaxKeywordLen + 1U> makeKeywordLenRanges()
{
    std::array<std::pair<size_t, size_t>, kMaxKeywordLen + 1U> ranges{};
    for (size_t len = 0; len <= kMaxKeywordLen; ++len) {
        size_t first = kKeywordEntries.size();
        size_t last = kKeywordEntries.size();
        for (size_t i = 0; i < kKeywordEntries.size(); ++i) {
            if (kKeywordEntries[i].text.size() == len) {
                if (first == kKeywordEntries.size()) {
                    first = i;
                }
                last = i + 1U;
            }
        }
        ranges[len] = (first == kKeywordEntries.size()) ? std::pair<size_t, size_t>{0U, 0U}
                                                        : std::pair<size_t, size_t>{first, last};
    }
    return ranges;
}

constexpr auto kKeywordLenRanges = makeKeywordLenRanges();

TokenKind classifyKeyword(std::string_view s)
{
    if (s.size() == 1U) {
        return (s[0] == '_') ? TokenKind::Underscore : TokenKind::Ident;
    }
    if (s.size() > kMaxKeywordLen) {
        return TokenKind::Ident;
    }
    const auto [lo, hi] = kKeywordLenRanges[s.size()];
    for (size_t i = lo; i < hi; ++i) {
        if (kKeywordEntries[i].text == s) {
            return kKeywordEntries[i].kind;
        }
    }
    return TokenKind::Ident;
}

} // namespace

std::span<const std::string_view> allKeywords()
{
    return kKeywordTexts;
}

StringPool::StringPool()
{
    m_ptrs.reserve(128U);
    m_lens.reserve(128U);
    m_hashes.reserve(128U);
    // SymId 0 = invalid sentinel.
    m_ptrs.push_back("");
    m_lens.push_back(0U);
    m_hashes.push_back(0U);
    m_slots.assign(256U, kInvalidSym);
}

uint32_t StringPool::hashFnv1a32(std::string_view text)
{
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : text) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return static_cast<uint32_t>(h ^ (h >> 32U));
}

void StringPool::grow()
{
    const size_t newCap = m_slots.size() * 2U;
    std::vector<SymId> next(newCap, kInvalidSym);
    const size_t mask = newCap - 1U;
    const auto total = static_cast<SymId>(m_ptrs.size());
    for (SymId id = 1U; id < total; ++id) {
        size_t pos = static_cast<size_t>(m_hashes[id]) & mask;
        while (next[pos] != kInvalidSym) {
            pos = (pos + 1U) & mask;
        }
        next[pos] = id;
    }
    m_slots = std::move(next);
}

SymId StringPool::intern(std::string_view text)
{
    assert(text.size() <= std::numeric_limits<uint32_t>::max());
    if (text.size() > std::numeric_limits<uint32_t>::max()) {
        return kInvalidSym;
    }
    if (m_ptrs.size() * 2U >= m_slots.size()) {
        grow();
    }
    const uint32_t hash = hashFnv1a32(text);
    const size_t mask = m_slots.size() - 1U;
    size_t pos = static_cast<size_t>(hash) & mask;
    while (m_slots[pos] != kInvalidSym) {
        const SymId existing = m_slots[pos];
        if (m_hashes[existing] == hash && m_lens[existing] == text.size()
            && (text.empty() || std::memcmp(m_ptrs[existing], text.data(), text.size()) == 0)) {
            return existing;
        }
        pos = (pos + 1U) & mask;
    }
    const auto id = static_cast<SymId>(m_ptrs.size());
    const char* ptr = m_arena.allocateCopy(text);
    m_ptrs.push_back(ptr);
    m_lens.push_back(static_cast<uint32_t>(text.size()));
    m_hashes.push_back(hash);
    m_slots[pos] = id;
    return id;
}

std::string_view StringPool::view(SymId id) const
{
    assert(id < m_ptrs.size());
    if (id >= m_ptrs.size()) {
        return {};
    }
    return std::string_view(m_ptrs[id], m_lens[id]);
}

uint32_t StringPool::size() const
{
    return static_cast<uint32_t>(m_ptrs.size() - 1U);
}

size_t StringPool::slabCount() const
{
    return m_arena.slabCount();
}

size_t StringPool::arenaBytes() const
{
    return m_arena.usedBytes();
}

TokenPool::TokenPool()
{
    kinds.push_back(TokenKind::Invalid);
    offsets.push_back(0);
    lengths.push_back(0);
    syms.push_back(kInvalidSym);
    flags.push_back(0);
}

TokenPool::TokenPool(FileId fileId, size_t reserveCount)
    : file(fileId)
{
    reserve(reserveCount);
    kinds.push_back(TokenKind::Invalid);
    offsets.push_back(0);
    lengths.push_back(0);
    syms.push_back(kInvalidSym);
    flags.push_back(0);
}

void TokenPool::reserve(size_t tokenCount)
{
    kinds.reserve(tokenCount);
    offsets.reserve(tokenCount);
    lengths.reserve(tokenCount);
    syms.reserve(tokenCount);
    flags.reserve(tokenCount);
}

void TokenPool::push(TokenKind kind, uint32_t offset, uint32_t length, SymId sym, uint8_t flagBits)
{
    kinds.push_back(kind);
    offsets.push_back(offset);
    lengths.push_back(length);
    syms.push_back(sym);
    flags.push_back(flagBits);
}

Span TokenPool::spanOf(TokIdx idx) const
{
    assert(idx < kinds.size());
    if (idx >= kinds.size()) {
        return Span{};
    }
    return Span{file, offsets[idx], lengths[idx]};
}

bool TokenPool::precededByNewline(TokIdx idx) const
{
    assert(idx < flags.size());
    if (idx >= flags.size()) {
        return false;
    }
    return (flags[idx] & kTokFlagNewline) != 0;
}

uint32_t TokenPool::count() const
{
    return static_cast<uint32_t>(kinds.size() - 1);
}

const char* tokenKindName(TokenKind kind)
{
    switch (kind) {
    case TokenKind::Invalid:
        return "invalid";
    case TokenKind::Eof:
        return "end of file";
    case TokenKind::Ident:
        return "identifier";
    case TokenKind::IntLit:
        return "integer literal";
    case TokenKind::FloatLit:
        return "float literal";
    case TokenKind::StringLit:
        return "string literal";
    case TokenKind::ByteLit:
        return "byte literal";
    case TokenKind::KwModule:
        return "'module'";
    case TokenKind::KwImport:
        return "'import'";
    case TokenKind::KwCImport:
        return "'cimport'";
    case TokenKind::KwCppImport:
        return "'cppimport'";
    case TokenKind::KwAs:
        return "'as'";
    case TokenKind::KwPub:
        return "'pub'";
    case TokenKind::KwFn:
        return "'fn'";
    case TokenKind::KwStruct:
        return "'struct'";
    case TokenKind::KwTable:
        return "'table'";
    case TokenKind::KwEnum:
        return "'enum'";
    case TokenKind::KwType:
        return "'type'";
    case TokenKind::KwDistinct:
        return "'distinct'";
    case TokenKind::KwCap:
        return "'cap'";
    case TokenKind::KwCapset:
        return "'capset'";
    case TokenKind::KwTrait:
        return "'trait'";
    case TokenKind::KwImpl:
        return "'impl'";
    case TokenKind::KwConst:
        return "'const'";
    case TokenKind::KwTest:
        return "'test'";
    case TokenKind::KwOverlay:
        return "'overlay'";
    case TokenKind::KwView:
        return "'view'";
    case TokenKind::KwLinear:
        return "'linear'";
    case TokenKind::KwCold:
        return "'cold'";
    case TokenKind::KwIn:
        return "'in'";
    case TokenKind::KwInout:
        return "'inout'";
    case TokenKind::KwMove:
        return "'move'";
    case TokenKind::KwMut:
        return "'mut'";
    case TokenKind::KwPar:
        return "'par'";
    case TokenKind::KwOwn:
        return "'own'";
    case TokenKind::KwOnce:
        return "'once'";
    case TokenKind::KwErr:
        return "'err'";
    case TokenKind::KwNeeds:
        return "'needs'";
    case TokenKind::KwFails:
        return "'fails'";
    case TokenKind::KwRequires:
        return "'requires'";
    case TokenKind::KwEnsures:
        return "'ensures'";
    case TokenKind::KwLet:
        return "'let'";
    case TokenKind::KwVar:
        return "'var'";
    case TokenKind::KwIf:
        return "'if'";
    case TokenKind::KwElse:
        return "'else'";
    case TokenKind::KwMatch:
        return "'match'";
    case TokenKind::KwFor:
        return "'for'";
    case TokenKind::KwIndependent:
        return "'independent'";
    case TokenKind::KwLoop:
        return "'loop'";
    case TokenKind::KwBreak:
        return "'break'";
    case TokenKind::KwContinue:
        return "'continue'";
    case TokenKind::KwReturn:
        return "'return'";
    case TokenKind::KwFail:
        return "'fail'";
    case TokenKind::KwDefer:
        return "'defer'";
    case TokenKind::KwErrDefer:
        return "'errdefer'";
    case TokenKind::KwWith:
        return "'with'";
    case TokenKind::KwScope:
        return "'scope'";
    case TokenKind::KwRace:
        return "'race'";
    case TokenKind::KwWeakSection:
        return "'weak_section'";
    case TokenKind::KwUpgrade:
        return "'upgrade'";
    case TokenKind::KwTrust:
        return "'trust'";
    case TokenKind::KwCatch:
        return "'catch'";
    case TokenKind::KwAnd:
        return "'and'";
    case TokenKind::KwOr:
        return "'or'";
    case TokenKind::KwTrue:
        return "'true'";
    case TokenKind::KwFalse:
        return "'false'";
    case TokenKind::KwZeroed:
        return "'zeroed'";
    case TokenKind::LParen:
        return "'('";
    case TokenKind::RParen:
        return "')'";
    case TokenKind::LBracket:
        return "'['";
    case TokenKind::RBracket:
        return "']'";
    case TokenKind::LBrace:
        return "'{'";
    case TokenKind::RBrace:
        return "'}'";
    case TokenKind::Comma:
        return "','";
    case TokenKind::Colon:
        return "':'";
    case TokenKind::Semi:
        return "';'";
    case TokenKind::Dot:
        return "'.'";
    case TokenKind::DotDot:
        return "'..'";
    case TokenKind::DotDotEq:
        return "'..='";
    case TokenKind::At:
        return "'@'";
    case TokenKind::Underscore:
        return "'_'";
    case TokenKind::Arrow:
        return "'->'";
    case TokenKind::FatArrow:
        return "'=>'";
    case TokenKind::Question:
        return "'?'";
    case TokenKind::QuestionQuestion:
        return "'?"
               "?'";
    case TokenKind::Plus:
        return "'+'";
    case TokenKind::Minus:
        return "'-'";
    case TokenKind::Star:
        return "'*'";
    case TokenKind::Slash:
        return "'/'";
    case TokenKind::Percent:
        return "'%'";
    case TokenKind::PlusPercent:
        return "'+%'";
    case TokenKind::MinusPercent:
        return "'-%'";
    case TokenKind::StarPercent:
        return "'*%'";
    case TokenKind::PlusPipe:
        return "'+|'";
    case TokenKind::MinusPipe:
        return "'-|'";
    case TokenKind::Amp:
        return "'&'";
    case TokenKind::Pipe:
        return "'|'";
    case TokenKind::PipeGt:
        return "'|>'";
    case TokenKind::Caret:
        return "'^'";
    case TokenKind::Shl:
        return "'<<'";
    case TokenKind::Shr:
        return "'>>'";
    case TokenKind::Bang:
        return "'!'";
    case TokenKind::Tilde:
        return "'~'";
    case TokenKind::Eq:
        return "'='";
    case TokenKind::EqEq:
        return "'=='";
    case TokenKind::BangEq:
        return "'!='";
    case TokenKind::Lt:
        return "'<'";
    case TokenKind::LtEq:
        return "'<='";
    case TokenKind::Gt:
        return "'>'";
    case TokenKind::GtEq:
        return "'>='";
    }
    return "unknown";
}

TokenPool lexFile(FileId fileId, const SourceManager& sources, StringPool& strings, DiagSink& diags)
{
    const std::string& src = sources.file(fileId).content;
    const auto n = static_cast<uint32_t>(src.size());
    const size_t srcLen = src.size();
    const size_t estTokens = ((srcLen / 40U) * 9U) + (((srcLen % 40U) * 9U) / 40U) + 16U;
    TokenPool pool(fileId, estTokens);
    uint32_t pos = 0;
    bool sawNewline = false;

    auto peek = [&](uint32_t delta = 0) -> char {
        return (pos + delta < n) ? src[pos + delta] : '\0';
    };

    while (pos < n) {
        const char c = src[pos];
        if (c == ' ' || c == '\t' || c == '\r') {
            ++pos;
            continue;
        }
        if (c == '\n') {
            sawNewline = true;
            ++pos;
            continue;
        }
        if (c == '/' && peek(1) == '/') {
            pos += 2;
            while (pos < n && src[pos] != '\n') {
                ++pos;
            }
            continue;
        }

        const uint8_t flagBits = sawNewline ? kTokFlagNewline : 0;
        sawNewline = false;
        const uint32_t start = pos;

        if (isIdentStart(c)) {
            ++pos;
            while (pos < n && isIdentCont(src[pos])) {
                ++pos;
            }
            const std::string_view text(src.data() + start, pos - start);
            const TokenKind kind = classifyKeyword(text);
            const SymId sym = (kind == TokenKind::Ident) ? strings.intern(text) : kInvalidSym;
            pool.push(kind, start, pos - start, sym, flagBits);
            continue;
        }

        if (isDigit(c)) {
            bool isFloat = false;
            bool isRadix = false;
            bool valid = true;

            if (c == '0' && (peek(1) == 'x' || peek(1) == 'X')) {
                isRadix = true;
                pos += 2;
                uint32_t digits = 0;
                while (pos < n && (isHexDigit(src[pos]) || src[pos] == '_')) {
                    if (isHexDigit(src[pos])) {
                        ++digits;
                    }
                    ++pos;
                }
                if (digits == 0) {
                    valid = false;
                }
            } else if (c == '0' && (peek(1) == 'b' || peek(1) == 'B')) {
                isRadix = true;
                pos += 2;
                uint32_t digits = 0;
                while (pos < n && (src[pos] == '0' || src[pos] == '1' || src[pos] == '_')) {
                    if (src[pos] == '0' || src[pos] == '1') {
                        ++digits;
                    }
                    ++pos;
                }
                if (pos < n && isDigit(src[pos])) {
                    valid = false;
                    while (pos < n && (isDigit(src[pos]) || src[pos] == '_')) {
                        ++pos;
                    }
                }
                if (digits == 0) {
                    valid = false;
                }
            } else {
                while (pos < n && (isDigit(src[pos]) || src[pos] == '_')) {
                    ++pos;
                }
                if (pos < n && src[pos] == '.' && isDigit(peek(1))) {
                    isFloat = true;
                    ++pos;
                    while (pos < n && (isDigit(src[pos]) || src[pos] == '_')) {
                        ++pos;
                    }
                }
                if (pos < n && (src[pos] == 'e' || src[pos] == 'E')) {
                    isFloat = true;
                    ++pos;
                    if (pos < n && (src[pos] == '+' || src[pos] == '-')) {
                        ++pos;
                    }
                    uint32_t expDigits = 0;
                    while (pos < n && (isDigit(src[pos]) || src[pos] == '_')) {
                        if (isDigit(src[pos])) {
                            ++expDigits;
                        }
                        ++pos;
                    }
                    if (expDigits == 0) {
                        valid = false;
                    }
                }
            }

            if (pos < n && isIdentStart(src[pos])) {
                const uint32_t sufStart = pos;
                while (pos < n && isIdentCont(src[pos])) {
                    ++pos;
                }
                const std::string_view suffix(src.data() + sufStart, pos - sufStart);
                const SuffixKind sk = classifyNumSuffix(suffix);
                if (sk == SuffixKind::Invalid) {
                    valid = false;
                } else if (sk == SuffixKind::Float) {
                    if (isRadix) {
                        valid = false;
                    } else {
                        isFloat = true;
                    }
                } else if (sk == SuffixKind::Int && isFloat) {
                    valid = false;
                }
            }

            const std::string_view text(src.data() + start, pos - start);
            if (!valid) {
                diags.error("E_LEX_INVALID_NUMBER", Span{fileId, start, pos - start},
                            "invalid numeric literal '" + std::string(text) + "'");
                pool.push(TokenKind::Invalid, start, pos - start, strings.intern(text), flagBits);
            } else {
                pool.push(isFloat ? TokenKind::FloatLit : TokenKind::IntLit, start, pos - start, strings.intern(text),
                          flagBits);
            }
            continue;
        }

        if (c == '"') {
            ++pos;
            bool closed = false;
            bool badEscape = false;
            uint32_t badEscOff = 0;
            uint32_t badEscLen = 0;
            while (pos < n) {
                if (src[pos] == '\\') {
                    if (pos + 1 < n && src[pos + 1] != '\n' && src[pos + 1] != '\r') {
                        if (src[pos + 1] == 'x') {
                            if (pos + 3 < n && isHexDigit(src[pos + 2]) && isHexDigit(src[pos + 3])) {
                                pos += 4;
                                continue;
                            }
                            if (!badEscape) {
                                badEscape = true;
                                badEscOff = pos;
                                badEscLen = 2;
                                if (pos + 2 < n && src[pos + 2] != '"' && src[pos + 2] != '\n'
                                    && src[pos + 2] != '\r') {
                                    ++badEscLen;
                                    if (pos + 3 < n && src[pos + 3] != '"' && src[pos + 3] != '\n'
                                        && src[pos + 3] != '\r') {
                                        ++badEscLen;
                                    }
                                }
                            }
                            pos += 2;
                            continue;
                        }
                        pos += 2;
                        continue;
                    }
                    ++pos;
                    break;
                }
                if (src[pos] == '"') {
                    ++pos;
                    closed = true;
                    break;
                }
                if (src[pos] == '\n' || src[pos] == '\r') {
                    break;
                }
                ++pos;
            }
            if (!closed) {
                diags.error("E_LEX_UNTERMINATED_STRING", Span{fileId, start, pos - start},
                            "unterminated string literal");
            }
            if (badEscape) {
                diags.error("E_LEX_INVALID_ESCAPE", Span{fileId, badEscOff, badEscLen},
                            "invalid hex escape in string literal (expected \\xHH)");
                pool.push(TokenKind::Invalid, start, pos - start, kInvalidSym, flagBits);
                continue;
            }
            const std::string_view text(src.data() + start, pos - start);
            pool.push(TokenKind::StringLit, start, pos - start, strings.intern(text), flagBits);
            continue;
        }

        if (c == '\'') {
            if (isIdentStart(peek(1)) && peek(2) != '\'') {
                uint32_t end = pos + 1;
                while (end < n && isIdentCont(src[end])) {
                    ++end;
                }
                if (end < n && src[end] == '\'') {
                    pos = end + 1;
                    diags.error("E_LEX_INVALID_BYTE", Span{fileId, start, pos - start},
                                "byte literal must contain a single byte");
                    pool.push(TokenKind::Invalid, start, pos - start, kInvalidSym, flagBits);
                    continue;
                }
                pos = end;
                const Span sp{fileId, start, pos - start};
                Diagnostic diag;
                diag.code = "E_PRIOR_RUST_LIFETIME";
                diag.severity = Severity::Error;
                diag.span = sp;
                diag.message = "Stria has no lifetime parameters like '"
                    + std::string(sources.slice(Span{fileId, start + 1, pos - start - 1})) + "'";
                diag.hint = "use non-escaping `view [T]` or `view(param) [T]` without lifetime annotations";
                diags.emit(std::move(diag));
                pool.push(TokenKind::Invalid, start, pos - start, kInvalidSym, flagBits);
                continue;
            }
            ++pos;
            bool hasBody = false;
            bool badEscape = false;
            if (pos < n && src[pos] == '\\') {
                if (pos + 1 < n && src[pos + 1] != '\n' && src[pos + 1] != '\r') {
                    if (src[pos + 1] == 'x') {
                        if (pos + 3 < n && isHexDigit(src[pos + 2]) && isHexDigit(src[pos + 3])) {
                            pos += 4;
                            hasBody = true;
                        } else {
                            pos += 2;
                            badEscape = true;
                        }
                    } else {
                        pos += 2;
                        hasBody = true;
                    }
                } else {
                    ++pos;
                }
            } else if (pos < n && src[pos] != '\'' && src[pos] != '\n' && src[pos] != '\r') {
                ++pos;
                hasBody = true;
            }

            if (badEscape) {
                while (pos < n && src[pos] != '\'' && src[pos] != '\n' && src[pos] != '\r') {
                    ++pos;
                }
                if (pos < n && src[pos] == '\'') {
                    ++pos;
                }
                diags.error("E_LEX_INVALID_ESCAPE", Span{fileId, start, pos - start},
                            "invalid hex byte escape (expected \\xHH)");
                pool.push(TokenKind::Invalid, start, pos - start, kInvalidSym, flagBits);
            } else if (pos < n && src[pos] == '\'') {
                ++pos;
                if (!hasBody) {
                    diags.error("E_LEX_EMPTY_BYTE", Span{fileId, start, pos - start}, "empty byte literal");
                    pool.push(TokenKind::Invalid, start, pos - start, kInvalidSym, flagBits);
                } else {
                    const std::string_view text(src.data() + start, pos - start);
                    pool.push(TokenKind::ByteLit, start, pos - start, strings.intern(text), flagBits);
                }
            } else {
                diags.error("E_LEX_UNTERMINATED_BYTE", Span{fileId, start, pos - start}, "unterminated byte literal");
                pool.push(TokenKind::Invalid, start, pos - start, kInvalidSym, flagBits);
            }
            continue;
        }

        auto emit = [&](TokenKind kind, uint32_t len) {
            pool.push(kind, start, len, kInvalidSym, flagBits);
            pos += len;
        };

        switch (c) {
        case '(':
            emit(TokenKind::LParen, 1);
            break;
        case ')':
            emit(TokenKind::RParen, 1);
            break;
        case '[':
            emit(TokenKind::LBracket, 1);
            break;
        case ']':
            emit(TokenKind::RBracket, 1);
            break;
        case '{':
            emit(TokenKind::LBrace, 1);
            break;
        case '}':
            emit(TokenKind::RBrace, 1);
            break;
        case ',':
            emit(TokenKind::Comma, 1);
            break;
        case ':':
            emit(TokenKind::Colon, 1);
            break;
        case ';':
            emit(TokenKind::Semi, 1);
            break;
        case '@':
            emit(TokenKind::At, 1);
            break;
        case '~':
            emit(TokenKind::Tilde, 1);
            break;
        case '^':
            emit(TokenKind::Caret, 1);
            break;
        case '&':
            emit(TokenKind::Amp, 1);
            break;
        case '|':
            if (peek(1) == '>') {
                emit(TokenKind::PipeGt, 2);
            } else {
                emit(TokenKind::Pipe, 1);
            }
            break;
        case '/':
            emit(TokenKind::Slash, 1);
            break;
        case '%':
            emit(TokenKind::Percent, 1);
            break;
        case '.':
            if (peek(1) == '.' && peek(2) == '=') {
                emit(TokenKind::DotDotEq, 3);
            } else if (peek(1) == '.') {
                emit(TokenKind::DotDot, 2);
            } else {
                emit(TokenKind::Dot, 1);
            }
            break;
        case '?':
            if (peek(1) == '?') {
                emit(TokenKind::QuestionQuestion, 2);
            } else {
                emit(TokenKind::Question, 1);
            }
            break;
        case '+':
            if (peek(1) == '%') {
                emit(TokenKind::PlusPercent, 2);
            } else if (peek(1) == '|') {
                emit(TokenKind::PlusPipe, 2);
            } else {
                emit(TokenKind::Plus, 1);
            }
            break;
        case '-':
            if (peek(1) == '>') {
                emit(TokenKind::Arrow, 2);
            } else if (peek(1) == '%') {
                emit(TokenKind::MinusPercent, 2);
            } else if (peek(1) == '|') {
                emit(TokenKind::MinusPipe, 2);
            } else {
                emit(TokenKind::Minus, 1);
            }
            break;
        case '*':
            if (peek(1) == '%') {
                emit(TokenKind::StarPercent, 2);
            } else {
                emit(TokenKind::Star, 1);
            }
            break;
        case '=':
            if (peek(1) == '=') {
                emit(TokenKind::EqEq, 2);
            } else if (peek(1) == '>') {
                emit(TokenKind::FatArrow, 2);
            } else {
                emit(TokenKind::Eq, 1);
            }
            break;
        case '!':
            if (peek(1) == '=') {
                emit(TokenKind::BangEq, 2);
            } else {
                emit(TokenKind::Bang, 1);
            }
            break;
        case '<':
            if (peek(1) == '<') {
                emit(TokenKind::Shl, 2);
            } else if (peek(1) == '=') {
                emit(TokenKind::LtEq, 2);
            } else {
                emit(TokenKind::Lt, 1);
            }
            break;
        case '>':
            if (peek(1) == '>') {
                emit(TokenKind::Shr, 2);
            } else if (peek(1) == '=') {
                emit(TokenKind::GtEq, 2);
            } else {
                emit(TokenKind::Gt, 1);
            }
            break;
        default: {
            const auto byteVal = static_cast<unsigned char>(c);
            std::string msg;
            if (byteVal >= 0x20 && byteVal < 0x7F) {
                msg = std::string("unexpected character '") + c + "'";
            } else {
                char hex[16];
                std::snprintf(hex, sizeof(hex), "0x%02x", static_cast<unsigned>(byteVal));
                msg = std::string("unexpected byte ") + hex;
            }
            diags.error("E_LEX_UNEXPECTED_CHAR", Span{fileId, start, 1}, std::move(msg));
            emit(TokenKind::Invalid, 1);
            break;
        }
        }
    }

    pool.push(TokenKind::Eof, n, 0, kInvalidSym, sawNewline ? kTokFlagNewline : 0);
    return pool;
}

bool decodeByteLit(std::string_view raw, uint8_t& out)
{
    if (raw.size() < 3 || raw.front() != '\'' || raw.back() != '\'') {
        return false;
    }
    if (raw[1] == '\\') {
        if (raw.size() == 4) {
            switch (raw[2]) {
            case 'n':
                out = static_cast<uint8_t>('\n');
                return true;
            case 'r':
                out = static_cast<uint8_t>('\r');
                return true;
            case 't':
                out = static_cast<uint8_t>('\t');
                return true;
            case '0':
                out = 0U;
                return true;
            case '\\':
                out = static_cast<uint8_t>('\\');
                return true;
            case '\'':
                out = static_cast<uint8_t>('\'');
                return true;
            case '"':
                out = static_cast<uint8_t>('"');
                return true;
            case 'x':
                return false;
            default:
                out = static_cast<uint8_t>(raw[2]);
                return true;
            }
        }
        if (raw.size() == 6 && raw[2] == 'x') {
            const int hi = hexDigitValue(raw[3]);
            const int lo = hexDigitValue(raw[4]);
            if (hi >= 0 && lo >= 0) {
                out = static_cast<uint8_t>((hi << 4) | lo);
                return true;
            }
        }
        return false;
    }
    if (raw.size() == 3) {
        out = static_cast<uint8_t>(raw[1]);
        return true;
    }
    return false;
}

bool unquoteStringLit(std::string_view raw, std::string& out)
{
    if (raw.size() < 2 || raw.front() != '"' || raw.back() != '"') {
        return false;
    }
    out.clear();
    out.reserve(raw.size() - 2);
    const size_t end = raw.size() - 1;
    for (size_t i = 1; i < end; ++i) {
        const char c = raw[i];
        if (c == '\\') {
            if (i + 1 >= end) {
                return false;
            }
            const char next = raw[++i];
            switch (next) {
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            case '\\':
                out.push_back('\\');
                break;
            case '"':
                out.push_back('"');
                break;
            case '\'':
                out.push_back('\'');
                break;
            case '0':
                out.push_back('\0');
                break;
            case 'x': {
                if (i + 2 >= end) {
                    return false;
                }
                const int hi = hexDigitValue(raw[i + 1]);
                const int lo = hexDigitValue(raw[i + 2]);
                if (hi < 0 || lo < 0) {
                    return false;
                }
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                break;
            }
            default:
                out.push_back(next);
                break;
            }
        } else {
            out.push_back(c);
        }
    }
    return true;
}

} // namespace Stria
