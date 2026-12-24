// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Diag.h"
#include "Lexer.h"
#include "Source.h"

#include <gtest/gtest.h>

#include <string>

namespace {

using namespace Stria;

TEST(LexerTest, AdjacentPipesLexAsTwoPipeTokens)
{
    SourceManager sm;
    StringPool strings;
    DiagSink diags;
    const FileId fid = sm.addFile("test.stria", "par || { a | b }");
    const TokenPool toks = lexFile(fid, sm, strings, diags);

    ASSERT_FALSE(diags.hasErrors());
    ASSERT_GE(toks.count(), 8U);
    EXPECT_EQ(toks.kinds[1], TokenKind::KwPar);
    EXPECT_EQ(toks.kinds[2], TokenKind::Pipe);
    EXPECT_EQ(toks.kinds[3], TokenKind::Pipe);
    EXPECT_EQ(toks.kinds[4], TokenKind::LBrace);
    EXPECT_EQ(toks.kinds[5], TokenKind::Ident);
    EXPECT_EQ(toks.kinds[6], TokenKind::Pipe);
    EXPECT_EQ(toks.kinds[7], TokenKind::Ident);
}

TEST(LexerTest, OperatorsAndLiterals)
{
    SourceManager sm;
    StringPool strings;
    DiagSink diags;
    const FileId fid = sm.addFile("ops.stria", "+% -% *% +| -| .. ..= ?? -> => 42u32 1.5f32 'a' \"hi\" // comment\nx");
    const TokenPool toks = lexFile(fid, sm, strings, diags);

    ASSERT_FALSE(diags.hasErrors());
    ASSERT_EQ(toks.count(), 16U);
    EXPECT_EQ(toks.kinds[1], TokenKind::PlusPercent);
    EXPECT_EQ(toks.kinds[2], TokenKind::MinusPercent);
    EXPECT_EQ(toks.kinds[3], TokenKind::StarPercent);
    EXPECT_EQ(toks.kinds[4], TokenKind::PlusPipe);
    EXPECT_EQ(toks.kinds[5], TokenKind::MinusPipe);
    EXPECT_EQ(toks.kinds[6], TokenKind::DotDot);
    EXPECT_EQ(toks.kinds[7], TokenKind::DotDotEq);
    EXPECT_EQ(toks.kinds[8], TokenKind::QuestionQuestion);
    EXPECT_EQ(toks.kinds[9], TokenKind::Arrow);
    EXPECT_EQ(toks.kinds[10], TokenKind::FatArrow);
    EXPECT_EQ(toks.kinds[11], TokenKind::IntLit);
    EXPECT_EQ(toks.kinds[12], TokenKind::FloatLit);
    EXPECT_EQ(toks.kinds[13], TokenKind::ByteLit);
    EXPECT_EQ(toks.kinds[14], TokenKind::StringLit);
    EXPECT_EQ(toks.kinds[15], TokenKind::Ident);
    EXPECT_TRUE(toks.precededByNewline(15));
    EXPECT_EQ(toks.kinds[16], TokenKind::Eof);
}

TEST(LexerTest, ByteLiteralEscapesAndEmptyRejection)
{
    SourceManager sm;
    StringPool strings;
    DiagSink diags;
    const FileId fid = sm.addFile("bytes.stria", "'\\x41' '\\n'");
    const TokenPool toks = lexFile(fid, sm, strings, diags);
    ASSERT_FALSE(diags.hasErrors());
    ASSERT_EQ(toks.count(), 3U);
    EXPECT_EQ(toks.kinds[1], TokenKind::ByteLit);
    EXPECT_EQ(toks.kinds[2], TokenKind::ByteLit);

    DiagSink badDiags;
    const FileId badFid = sm.addFile("empty.stria", "''");
    (void)lexFile(badFid, sm, strings, badDiags);
    ASSERT_TRUE(badDiags.hasErrors());
    EXPECT_EQ(badDiags.diagnostics()[0].code, "E_LEX_EMPTY_BYTE");

    const char* badEscapes[] = {"'\\x4'", "'\\xZZ'"};
    for (const char* text : badEscapes) {
        SCOPED_TRACE(text);
        DiagSink escDiags;
        const FileId efid = sm.addFile("esc.stria", text);
        const TokenPool etoks = lexFile(efid, sm, strings, escDiags);
        ASSERT_EQ(escDiags.diagnostics().size(), 1U);
        EXPECT_EQ(escDiags.diagnostics()[0].code, "E_LEX_INVALID_ESCAPE");
        ASSERT_EQ(etoks.count(), 2U);
        EXPECT_EQ(etoks.kinds[1], TokenKind::Invalid);
    }

    DiagSink multiDiags;
    const FileId mfid = sm.addFile("multi.stria", "'ab'");
    const TokenPool mtoks = lexFile(mfid, sm, strings, multiDiags);
    ASSERT_EQ(multiDiags.diagnostics().size(), 1U);
    EXPECT_EQ(multiDiags.diagnostics()[0].code, "E_LEX_INVALID_BYTE");
    ASSERT_EQ(mtoks.count(), 2U);
    EXPECT_EQ(mtoks.kinds[1], TokenKind::Invalid);
}

TEST(LexerTest, BackslashBeforeNewlineDoesNotSwallowNextLine)
{
    SourceManager sm;
    StringPool strings;
    DiagSink diags;
    const FileId fid = sm.addFile("eol.stria", "\"abc\\\nx");
    const TokenPool toks = lexFile(fid, sm, strings, diags);
    ASSERT_TRUE(diags.hasErrors());
    ASSERT_EQ(toks.count(), 3U);
    EXPECT_EQ(toks.kinds[1], TokenKind::StringLit);
    EXPECT_EQ(toks.kinds[2], TokenKind::Ident);
    EXPECT_TRUE(toks.precededByNewline(2));
}

TEST(LexerTest, RejectsMalformedNumericLiterals)
{
    const char* cases[] = {"0x", "0b", "0b2", "0xG", "1e", "1e+", "42foo", "1.5u32", "0b10f32", "42u08", "42u01"};
    for (const char* text : cases) {
        SCOPED_TRACE(text);
        SourceManager sm;
        StringPool strings;
        DiagSink diags;
        const FileId fid = sm.addFile("num.stria", text);
        const TokenPool toks = lexFile(fid, sm, strings, diags);
        EXPECT_TRUE(diags.hasErrors());
        if (!diags.diagnostics().empty()) {
            EXPECT_EQ(diags.diagnostics()[0].code, "E_LEX_INVALID_NUMBER");
        }
        EXPECT_EQ(toks.kinds[1], TokenKind::Invalid);
    }

    // In hexadecimal literals, 'f' is a hex digit, so 0x10f32 is a valid integer literal.
    SourceManager sm;
    StringPool strings;
    DiagSink diags;
    const FileId fid = sm.addFile("hex.stria", "0x10f32");
    const TokenPool toks = lexFile(fid, sm, strings, diags);
    EXPECT_FALSE(diags.hasErrors());
    ASSERT_EQ(toks.count(), 2U);
    EXPECT_EQ(toks.kinds[1], TokenKind::IntLit);
}

TEST(LexerTest, NonAsciiUnexpectedByteProducesSafeAsciiDiagnostic)
{
    SourceManager sm;
    StringPool strings;
    DiagSink diags;
    const FileId fid = sm.addFile("bin.stria", std::string("\xFF", 1));
    (void)lexFile(fid, sm, strings, diags);
    ASSERT_TRUE(diags.hasErrors());
    EXPECT_NE(diags.diagnostics()[0].message.find("0xff"), std::string::npos);
}

TEST(LexerTest, PriorAwareRustLifetimeDiagnostic)
{
    SourceManager sm;
    StringPool strings;
    DiagSink diags;
    const FileId fid = sm.addFile("life.stria", "struct Foo['a] {}");
    (void)lexFile(fid, sm, strings, diags);

    ASSERT_TRUE(diags.hasErrors());
    ASSERT_EQ(diags.diagnostics().size(), 1U);
    EXPECT_EQ(diags.diagnostics()[0].code, "E_PRIOR_RUST_LIFETIME");
}

TEST(LexerTest, StringPoolGrowsBeyondInitialCapacity)
{
    StringPool strings;
    for (int i = 0; i < 400; ++i) {
        const std::string name = "sym_" + std::to_string(i);
        const SymId id = strings.intern(name);
        EXPECT_EQ(strings.view(id), name);
    }
    EXPECT_EQ(strings.size(), 400U);
    EXPECT_EQ(strings.intern("sym_0"), strings.intern("sym_0"));
    EXPECT_EQ(strings.intern("sym_399"), strings.intern("sym_399"));
}

TEST(LexerTest, StringAndByteHexEscapeValidationAndDecoding)
{
    // Valid hex escapes in byte and string literals lex without errors.
    {
        SourceManager sm;
        StringPool strings;
        DiagSink diags;
        const FileId fid = sm.addFile("hex_esc.stria",
                                      "let a = '\\x1b'\nlet b = '\\x00'\nlet c = '\\xff'\nlet s = "
                                      "\"\\x1b[38;5;0m\"\nlet t = \"\\x1babc\"\nlet u = \"\\\\x1g\"\n");
        const TokenPool toks = lexFile(fid, sm, strings, diags);
        EXPECT_FALSE(diags.hasErrors()) << diags.renderHuman(sm);
        ASSERT_GE(toks.count(), 25U);
    }

    // Shared decoding helpers decode hex and standard escapes identically.
    {
        uint8_t b = 0;
        ASSERT_TRUE(decodeByteLit("'\\x00'", b));
        EXPECT_EQ(b, 0x00U);
        ASSERT_TRUE(decodeByteLit("'\\x1b'", b));
        EXPECT_EQ(b, 0x1BU);
        ASSERT_TRUE(decodeByteLit("'\\x7F'", b));
        EXPECT_EQ(b, 0x7FU);
        ASSERT_TRUE(decodeByteLit("'\\xff'", b));
        EXPECT_EQ(b, 0xFFU);
        EXPECT_FALSE(decodeByteLit("'\\x'", b));
        EXPECT_FALSE(decodeByteLit("'\\x1'", b));
        EXPECT_FALSE(decodeByteLit("'\\xZZ'", b));

        std::string s;
        ASSERT_TRUE(unquoteStringLit("\"\\x1b[38;5;0m\"", s));
        EXPECT_EQ(s.size(), 9U);
        EXPECT_EQ(static_cast<uint8_t>(s[0]), 0x1BU);
        EXPECT_EQ(s.substr(1), "[38;5;0m");

        ASSERT_TRUE(unquoteStringLit("\"\\x1babc\"", s));
        EXPECT_EQ(s.size(), 4U);
        EXPECT_EQ(static_cast<uint8_t>(s[0]), 0x1BU);
        EXPECT_EQ(s.substr(1), "abc");

        ASSERT_TRUE(unquoteStringLit("\"\\x00\\x1b\\xff\"", s));
        EXPECT_EQ(s.size(), 3U);
        EXPECT_EQ(static_cast<uint8_t>(s[0]), 0x00U);
        EXPECT_EQ(static_cast<uint8_t>(s[1]), 0x1BU);
        EXPECT_EQ(static_cast<uint8_t>(s[2]), 0xFFU);

        ASSERT_TRUE(unquoteStringLit("\"\\\\x1b\"", s));
        EXPECT_EQ(s, "\\x1b");
        EXPECT_FALSE(unquoteStringLit("\"\\x1\"", s));
        EXPECT_FALSE(unquoteStringLit("\"\\xGG\"", s));
    }

    // Incomplete or non-hex string escapes fail with E_LEX_INVALID_ESCAPE.
    const char* badStrings[] = {"\"\\x\"", "\"\\x1\"", "\"\\x1g\"", "\"\\xZZ\"", "\"prefix\\x1\""};
    for (const char* text : badStrings) {
        SCOPED_TRACE(text);
        SourceManager sm;
        StringPool strings;
        DiagSink diags;
        const FileId fid = sm.addFile("bad_hex_str.stria", text);
        const TokenPool toks = lexFile(fid, sm, strings, diags);
        EXPECT_TRUE(diags.hasErrors()) << diags.renderHuman(sm);
        if (!diags.diagnostics().empty()) {
            EXPECT_EQ(diags.diagnostics()[0].code, "E_LEX_INVALID_ESCAPE") << diags.renderHuman(sm);
        }
        EXPECT_GE(toks.count(), 2U);
        if (toks.count() >= 2U) {
            EXPECT_EQ(toks.kinds[1], TokenKind::Invalid);
        }
    }
}

} // namespace
