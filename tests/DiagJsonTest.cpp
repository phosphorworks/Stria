// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Parser.h"
#include "Source.h"

#include <gtest/gtest.h>

#include <limits>
#include <string>

namespace {

using namespace Stria;

TEST(DiagJsonTest, RendersCleanOkJson)
{
    SourceManager sm;
    StringPool strings;
    DiagSink diags;
    const FileId fid = sm.addFile("ok.stria", "module ok\nfn main() {}\n");
    const TokenPool toks = lexFile(fid, sm, strings, diags);
    AstPool ast;
    (void)parseFile(toks, sm, strings, ast, diags);

    const std::string json = diags.renderJson(sm, 1.25);
    EXPECT_NE(json.find("\"ok\":true"), std::string::npos);
    EXPECT_NE(json.find("\"diagnostics\":[]"), std::string::npos);
}

TEST(DiagJsonTest, RendersStructuredErrorWithSpanAndFix)
{
    SourceManager sm;
    StringPool strings;
    DiagSink diags;
    const FileId fid = sm.addFile("bad.stria", "module bad\nfn f() { foo(&mut x) }\n");
    const TokenPool toks = lexFile(fid, sm, strings, diags);
    AstPool ast;
    (void)parseFile(toks, sm, strings, ast, diags);

    ASSERT_TRUE(diags.hasErrors());
    const std::string json = diags.renderJson(sm, 0.5);
    EXPECT_NE(json.find("\"ok\":false"), std::string::npos);
    EXPECT_NE(json.find("\"code\":\"E_PRIOR_RUST_AMP_MUT\""), std::string::npos);
    EXPECT_NE(json.find("\"file\":\"bad.stria\""), std::string::npos);
    EXPECT_NE(json.find("\"line\":2"), std::string::npos);
    EXPECT_NE(json.find("\"confidence\":\"machine_applicable\""), std::string::npos);
    EXPECT_NE(json.find("\"replace\":\"inout\""), std::string::npos);
}

TEST(DiagJsonTest, EscapesSpecialCharactersAndClampsNonFiniteElapsedAndCarets)
{
    SourceManager sm;
    const FileId fid = sm.addFile("esc.stria", "short\nline2\n");
    DiagSink diags;
    diags.error("E_ESC", Span{fid, 0, 500}, "quote \" slash \\ nl \n ctrl \x07");

    const std::string json = diags.renderJson(sm, std::numeric_limits<double>::quiet_NaN());
    EXPECT_NE(json.find("\"elapsed_ms\":0.000"), std::string::npos);
    EXPECT_NE(json.find("\\\""), std::string::npos);
    EXPECT_NE(json.find("\\\\"), std::string::npos);
    EXPECT_NE(json.find("\\n"), std::string::npos);
    EXPECT_NE(json.find("\\u0007"), std::string::npos);

    const std::string human = diags.renderHuman(sm);
    // Carets must clamp to the 5-character line "short", not print 500 carets.
    EXPECT_NE(human.find("  ^^^^^\n"), std::string::npos);
    EXPECT_EQ(human.find("^^^^^^"), std::string::npos);
}

} // namespace
