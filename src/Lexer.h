// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "AstArena.h"
#include "Diag.h"
#include "Source.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Stria {

using SymId = uint32_t;
inline constexpr SymId kInvalidSym = 0;

class StringPool
{
public:
    StringPool();
    StringPool(const StringPool&) = delete;
    StringPool& operator=(const StringPool&) = delete;
    StringPool(StringPool&&) noexcept = default;
    StringPool& operator=(StringPool&&) noexcept = default;

    SymId intern(std::string_view text);
    std::string_view view(SymId id) const;
    uint32_t size() const;
    size_t slabCount() const;
    size_t arenaBytes() const;

private:
    void grow();
    static uint32_t hashFnv1a32(std::string_view text);

    ByteSlabArena m_arena;
    std::vector<const char*> m_ptrs;
    std::vector<uint32_t> m_lens;
    std::vector<uint32_t> m_hashes;
    std::vector<SymId> m_slots;
};

enum class TokenKind : uint8_t {
    Invalid = 0,
    Eof,

    // Identifiers and literals
    Ident,
    IntLit,
    FloatLit,
    StringLit,
    ByteLit,

    // Reserved keywords
    KwModule,
    KwImport,
    KwCImport,
    KwCppImport,
    KwAs,
    KwPub,
    KwFn,
    KwStruct,
    KwTable,
    KwEnum,
    KwType,
    KwDistinct,
    KwCap,
    KwCapset,
    KwTrait,
    KwImpl,
    KwConst,
    KwTest,
    KwOverlay,
    KwView,
    KwLinear,
    KwCold,
    KwIn,
    KwInout,
    KwMove,
    KwMut,
    KwPar,
    KwOwn,
    KwOnce,
    KwErr,
    KwNeeds,
    KwFails,
    KwRequires,
    KwEnsures,
    KwLet,
    KwVar,
    KwIf,
    KwElse,
    KwMatch,
    KwFor,
    KwIndependent,
    KwLoop,
    KwBreak,
    KwContinue,
    KwReturn,
    KwFail,
    KwDefer,
    KwErrDefer,
    KwWith,
    KwScope,
    KwRace,
    KwWeakSection,
    KwUpgrade,
    KwTrust,
    KwCatch,
    KwAnd,
    KwOr,
    KwTrue,
    KwFalse,
    KwZeroed,

    // Delimiters and punctuation
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Colon,
    Semi,
    Dot,
    DotDot,
    DotDotEq,
    At,
    Underscore,
    Arrow,
    FatArrow,
    Question,
    QuestionQuestion,

    // Operators
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    PlusPercent,
    MinusPercent,
    StarPercent,
    PlusPipe,
    MinusPipe,
    Amp,
    Pipe, // Always single '|'. Adjacent "||" lexes as two Pipe tokens.
    PipeGt, // '|>' left-to-right dataflow pipe operator.
    Caret,
    Shl,
    Shr,
    Bang,
    Tilde,
    Eq,
    EqEq,
    BangEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
};
static_assert(sizeof(TokenKind) == 1, "TokenKind must fit in uint8_t");

inline constexpr uint8_t kTokFlagNewline = 1U << 0U;

using TokIdx = uint32_t;

// Structure-of-Arrays token stream (index 0 is reserved as invalid sentinel).
struct TokenPool
{
    FileId file = kInvalidFile;
    std::vector<TokenKind> kinds;
    std::vector<uint32_t> offsets;
    std::vector<uint32_t> lengths;
    std::vector<SymId> syms;
    std::vector<uint8_t> flags;

    TokenPool();
    TokenPool(FileId fileId, size_t reserveCount);
    void reserve(size_t tokenCount);
    void push(TokenKind kind, uint32_t offset, uint32_t length, SymId sym, uint8_t flagBits);
    Span spanOf(TokIdx idx) const;
    bool precededByNewline(TokIdx idx) const;
    uint32_t count() const;
};

std::span<const std::string_view> allKeywords();
const char* tokenKindName(TokenKind kind);
bool decodeByteLit(std::string_view raw, uint8_t& out);
bool unquoteStringLit(std::string_view raw, std::string& out);
TokenPool lexFile(FileId fileId, const SourceManager& sources, StringPool& strings, DiagSink& diags);

} // namespace Stria
