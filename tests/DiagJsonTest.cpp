// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Parser.h"
#include "Source.h"

#include <gtest/gtest.h>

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

} // namespace
