// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Lexer.h"

#include <cassert>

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

TokenKind classifyKeyword(std::string_view s)
{
    if (s == "_")
        return TokenKind::Underscore;
    if (s == "module")
        return TokenKind::KwModule;
    if (s == "import")
        return TokenKind::KwImport;
    if (s == "cimport")
        return TokenKind::KwCImport;
    if (s == "cppimport")
        return TokenKind::KwCppImport;
    if (s == "as")
        return TokenKind::KwAs;
    if (s == "pub")
        return TokenKind::KwPub;
    if (s == "fn")
        return TokenKind::KwFn;
    if (s == "struct")
        return TokenKind::KwStruct;
    if (s == "table")
        return TokenKind::KwTable;
    if (s == "enum")
        return TokenKind::KwEnum;
    if (s == "type")
        return TokenKind::KwType;
    if (s == "distinct")
        return TokenKind::KwDistinct;
    if (s == "cap")
        return TokenKind::KwCap;
    if (s == "capset")
        return TokenKind::KwCapset;
    if (s == "const")
        return TokenKind::KwConst;
    if (s == "test")
        return TokenKind::KwTest;
    if (s == "overlay")
        return TokenKind::KwOverlay;
    if (s == "view")
        return TokenKind::KwView;
    if (s == "linear")
        return TokenKind::KwLinear;
    if (s == "cold")
        return TokenKind::KwCold;
    if (s == "in")
        return TokenKind::KwIn;
    if (s == "inout")
        return TokenKind::KwInout;
    if (s == "move")
        return TokenKind::KwMove;
    if (s == "mut")
        return TokenKind::KwMut;
    if (s == "par")
        return TokenKind::KwPar;
    if (s == "own")
        return TokenKind::KwOwn;
    if (s == "once")
        return TokenKind::KwOnce;
    if (s == "err")
        return TokenKind::KwErr;
    if (s == "needs")
        return TokenKind::KwNeeds;
    if (s == "fails")
        return TokenKind::KwFails;
    if (s == "requires")
        return TokenKind::KwRequires;
    if (s == "ensures")
        return TokenKind::KwEnsures;
    if (s == "let")
        return TokenKind::KwLet;
    if (s == "var")
        return TokenKind::KwVar;
    if (s == "if")
        return TokenKind::KwIf;
    if (s == "else")
        return TokenKind::KwElse;
    if (s == "match")
        return TokenKind::KwMatch;
    if (s == "for")
        return TokenKind::KwFor;
    if (s == "independent")
        return TokenKind::KwIndependent;
    if (s == "loop")
        return TokenKind::KwLoop;
    if (s == "break")
        return TokenKind::KwBreak;
    if (s == "continue")
        return TokenKind::KwContinue;
    if (s == "return")
        return TokenKind::KwReturn;
    if (s == "fail")
        return TokenKind::KwFail;
    if (s == "defer")
        return TokenKind::KwDefer;
    if (s == "errdefer")
        return TokenKind::KwErrDefer;
    if (s == "with")
        return TokenKind::KwWith;
    if (s == "scope")
        return TokenKind::KwScope;
    if (s == "weak_section")
        return TokenKind::KwWeakSection;
    if (s == "upgrade")
        return TokenKind::KwUpgrade;
    if (s == "trust")
        return TokenKind::KwTrust;
    if (s == "catch")
        return TokenKind::KwCatch;
    if (s == "and")
        return TokenKind::KwAnd;
    if (s == "or")
        return TokenKind::KwOr;
    if (s == "true")
        return TokenKind::KwTrue;
    if (s == "false")
        return TokenKind::KwFalse;
    if (s == "zeroed")
        return TokenKind::KwZeroed;
    return TokenKind::Ident;
}

} // namespace

StringPool::StringPool()
{
    m_strings.emplace_back(""); // SymId 0 = invalid sentinel
    m_slots.assign(256, kInvalidSym);
}

uint64_t StringPool::hashFnv1a(std::string_view text)
{
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : text) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

void StringPool::grow()
{
    const size_t newCap = m_slots.size() * 2;
    std::vector<SymId> next(newCap, kInvalidSym);
    const size_t mask = newCap - 1;
    for (SymId id = 1; id < static_cast<SymId>(m_strings.size()); ++id) {
        size_t pos = static_cast<size_t>(hashFnv1a(m_strings[id])) & mask;
        while (next[pos] != kInvalidSym) {
            pos = (pos + 1) & mask;
        }
        next[pos] = id;
    }
    m_slots = std::move(next);
}

SymId StringPool::intern(std::string_view text)
{
    if (m_strings.size() * 2 >= m_slots.size()) {
        grow();
    }
    const size_t mask = m_slots.size() - 1;
    size_t pos = static_cast<size_t>(hashFnv1a(text)) & mask;
    while (m_slots[pos] != kInvalidSym) {
        const SymId existing = m_slots[pos];
        if (m_strings[existing] == text) {
            return existing;
        }
        pos = (pos + 1) & mask;
    }
    const auto id = static_cast<SymId>(m_strings.size());
    m_strings.emplace_back(text);
    m_slots[pos] = id;
    return id;
}

std::string_view StringPool::view(SymId id) const
{
    assert(id < m_strings.size());
    return m_strings[id];
}

uint32_t StringPool::size() const
{
    return static_cast<uint32_t>(m_strings.size() - 1);
}

TokenPool::TokenPool()
{
    kinds.push_back(TokenKind::Invalid);
    offsets.push_back(0);
    lengths.push_back(0);
    syms.push_back(kInvalidSym);
    flags.push_back(0);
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
    return Span{file, offsets[idx], lengths[idx]};
}

bool TokenPool::precededByNewline(TokIdx idx) const
{
    assert(idx < flags.size());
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
    TokenPool pool;
    pool.file = fileId;

    const std::string& src = sources.file(fileId).content;
    const auto n = static_cast<uint32_t>(src.size());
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
        // Line comment: // ...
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

        // Identifier or keyword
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

        // Numeric literal (int or float, with optional suffixes like u32, f32)
        if (isDigit(c)) {
            bool isFloat = false;
            if (c == '0' && (peek(1) == 'x' || peek(1) == 'X')) {
                pos += 2;
                while (pos < n && (isHexDigit(src[pos]) || src[pos] == '_')) {
                    ++pos;
                }
            } else if (c == '0' && (peek(1) == 'b' || peek(1) == 'B')) {
                pos += 2;
                while (pos < n && (src[pos] == '0' || src[pos] == '1' || src[pos] == '_')) {
                    ++pos;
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
                    while (pos < n && (isDigit(src[pos]) || src[pos] == '_')) {
                        ++pos;
                    }
                }
            }
            // Optional type suffix (e.g., u32, i64, f32, f64, usize)
            if (pos < n && isIdentStart(src[pos])) {
                const uint32_t sufStart = pos;
                while (pos < n && isIdentCont(src[pos])) {
                    ++pos;
                }
                if (src[sufStart] == 'f') {
                    isFloat = true;
                }
            }
            const std::string_view text(src.data() + start, pos - start);
            pool.push(isFloat ? TokenKind::FloatLit : TokenKind::IntLit, start, pos - start, strings.intern(text),
                      flagBits);
            continue;
        }

        // String literal
        if (c == '"') {
            ++pos;
            bool closed = false;
            while (pos < n) {
                if (src[pos] == '\\' && pos + 1 < n) {
                    pos += 2;
                    continue;
                }
                if (src[pos] == '"') {
                    ++pos;
                    closed = true;
                    break;
                }
                if (src[pos] == '\n') {
                    break;
                }
                ++pos;
            }
            if (!closed) {
                diags.error("E_LEX_UNTERMINATED_STRING", Span{fileId, start, pos - start},
                            "unterminated string literal");
            }
            const std::string_view text(src.data() + start, pos - start);
            pool.push(TokenKind::StringLit, start, pos - start, strings.intern(text), flagBits);
            continue;
        }

        // Byte literal 'a' or '\n' (also detects Rust lifetime prior like `'a`)
        if (c == '\'') {
            if (isIdentStart(peek(1)) && peek(2) != '\'') {
                ++pos;
                while (pos < n && isIdentCont(src[pos])) {
                    ++pos;
                }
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
            if (pos < n && src[pos] == '\\' && pos + 1 < n) {
                pos += 2;
            } else if (pos < n && src[pos] != '\'' && src[pos] != '\n') {
                ++pos;
            }
            if (pos < n && src[pos] == '\'') {
                ++pos;
                const std::string_view text(src.data() + start, pos - start);
                pool.push(TokenKind::ByteLit, start, pos - start, strings.intern(text), flagBits);
            } else {
                diags.error("E_LEX_UNTERMINATED_BYTE", Span{fileId, start, pos - start}, "unterminated byte literal");
                pool.push(TokenKind::Invalid, start, pos - start, kInvalidSym, flagBits);
            }
            continue;
        }

        // Punctuation and operators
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
            emit(TokenKind::Pipe, 1);
            break; // Always single '|' per SPEC.llm.md §1!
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
        default:
            diags.error("E_LEX_UNEXPECTED_CHAR", Span{fileId, start, 1},
                        std::string("unexpected character '") + c + "'");
            emit(TokenKind::Invalid, 1);
            break;
        }
    }

    pool.push(TokenKind::Eof, n, 0, kInvalidSym, sawNewline ? kTokFlagNewline : 0);
    return pool;
}

} // namespace Stria
