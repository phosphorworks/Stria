// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Diag.h"
#include "Lexer.h"
#include "Source.h"

#include <gtest/gtest.h>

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
    ASSERT_GE(toks.count(), 7U);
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

TEST(LexerTest, StringPoolInterningIsDeterministic)
{
    StringPool strings;
    const SymId a = strings.intern("surfaces");
    const SymId b = strings.intern("surfaces");
    const SymId c = strings.intern("quads");
    EXPECT_EQ(a, b);
    EXPECT_NE(a, c);
    EXPECT_EQ(strings.view(a), "surfaces");
    EXPECT_EQ(strings.view(c), "quads");
}

} // namespace
