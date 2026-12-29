// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Linter.h"

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Parser.h"
#include "Query.h"
#include "Source.h"

#include <algorithm>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace Stria {

namespace LinterDetail {

std::string_view lastPathSegment(std::string_view p)
{
    const size_t slash = p.rfind('/');
    return (slash == std::string_view::npos) ? p : p.substr(slash + 1U);
}

bool isWhitespaceOnly(std::string_view text)
{
    for (char c : text) {
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
            return false;
        }
    }
    return true;
}

bool isSimpleForNegation(const AstPool& ast, NodeId node)
{
    if (node == kInvalidNode || node >= ast.kinds.size()) {
        return false;
    }
    switch (ast.kinds[node]) {
    case NodeKind::IdentExpr:
    case NodeKind::LiteralExpr:
    case NodeKind::EmbedExpr:
    case NodeKind::CallExpr:
    case NodeKind::IndexExpr:
    case NodeKind::FieldExpr:
    case NodeKind::TupleIndexExpr:
    case NodeKind::TupleExpr:
    case NodeKind::TryExpr:
        return true;
    default:
        return false;
    }
}

bool isBoolLiteral(const AstPool& ast, NodeId node, bool& outValue)
{
    if (node == kInvalidNode || node >= ast.kinds.size() || ast.kinds[node] != NodeKind::LiteralExpr) {
        return false;
    }
    const auto tk = static_cast<TokenKind>(ast.c[node]);
    if (tk == TokenKind::KwTrue) {
        outValue = true;
        return true;
    }
    if (tk == TokenKind::KwFalse) {
        outValue = false;
        return true;
    }
    return false;
}

TokIdx tokenEndIndex(const TokenPool& tokens)
{
    TokIdx end = tokens.count();
    while (end > 1U && tokens.kinds[end - 1U] == TokenKind::Eof) {
        --end;
    }
    return end;
}

TokIdx findTokenStartingAt(const TokenPool& tokens, TokIdx tokEnd, uint32_t offset)
{
    if (tokEnd <= 1U) {
        return 0;
    }
    const auto beginIt = tokens.offsets.begin() + 1;
    const auto endIt = tokens.offsets.begin() + static_cast<std::ptrdiff_t>(tokEnd);
    const auto it = std::lower_bound(beginIt, endIt, offset);
    if (it == endIt || *it != offset) {
        return 0;
    }
    return static_cast<TokIdx>(it - tokens.offsets.begin());
}

TokIdx findTokenEndingAt(const TokenPool& tokens, TokIdx tokEnd, uint32_t endOffset)
{
    if (tokEnd <= 1U || endOffset == 0) {
        return 0;
    }
    const auto beginIt = tokens.offsets.begin() + 1;
    const auto endIt = tokens.offsets.begin() + static_cast<std::ptrdiff_t>(tokEnd);
    auto it = std::lower_bound(beginIt, endIt, endOffset);
    if (it == beginIt) {
        return 0;
    }
    --it;
    const auto idx = static_cast<TokIdx>(it - tokens.offsets.begin());
    if (tokens.offsets[idx] + tokens.lengths[idx] == endOffset) {
        return idx;
    }
    return 0;
}

bool hasSingleEnclosingParens(const TokenPool& tokens, TokIdx firstTok, TokIdx lastTok)
{
    if (firstTok == 0 || lastTok <= firstTok) {
        return false;
    }
    if (tokens.kinds[firstTok] != TokenKind::LParen || tokens.kinds[lastTok] != TokenKind::RParen) {
        return false;
    }
    int bal = 0;
    for (TokIdx t = firstTok; t < lastTok; ++t) {
        if (tokens.kinds[t] == TokenKind::LParen) {
            ++bal;
        } else if (tokens.kinds[t] == TokenKind::RParen) {
            --bal;
        }
        if (bal <= 0) {
            return false;
        }
    }
    return bal == 1;
}

struct SinglePassResult
{
    std::vector<LintDiagnostic> diagnostics;
    bool hasSyntaxErrors = false;
};

SinglePassResult runSingleLintPass(std::string_view filePath, std::string_view content, TargetInfo target)
{
    SinglePassResult result;
    auto& out = result.diagnostics;

    SourceManager sources;
    StringPool strings;
    DiagSink diags;
    const FileId fid = sources.addFile(std::string(filePath), std::string(content));
    const TokenPool tokens = lexFile(fid, sources, strings, diags);
    const std::string& src = sources.file(fid).content;
    const auto len = static_cast<uint32_t>(src.size());

    auto pushSyntaxDiags = [&](const DiagSink& sink) {
        for (const auto& d : sink.diagnostics()) {
            if (d.severity != Severity::Error) {
                continue;
            }
            const LineCol lc = sources.lineCol(d.span);
            LintDiagnostic ld;
            ld.file = std::string(filePath);
            ld.line = lc.line;
            ld.col = lc.col;
            ld.code = d.code;
            ld.severity = "error";
            ld.message = d.message;
            ld.fixable = false;
            out.push_back(std::move(ld));
        }
    };

    if (diags.hasErrors()) {
        result.hasSyntaxErrors = true;
        pushSyntaxDiags(diags);
        return result;
    }

    // Parse AST and bail out before running lint rules or autofixes if syntax errors exist.
    AstPool ast;
    DiagSink parseDiags;
    const NodeId fileRoot = parseFile(tokens, sources, strings, ast, parseDiags);
    if (parseDiags.hasErrors()) {
        result.hasSyntaxErrors = true;
        pushSyntaxDiags(parseDiags);
        return result;
    }

    auto makeDiag = [&](uint32_t offset, std::string code, std::string msg, bool fixable, LintEdit edit) {
        const LineCol lc = sources.lineCol(Span{fid, offset, 1U});
        LintDiagnostic d;
        d.file = std::string(filePath);
        d.line = lc.line;
        d.col = lc.col;
        d.code = std::move(code);
        d.severity = "warning";
        d.message = std::move(msg);
        d.fixable = fixable;
        d.edit = std::move(edit);
        out.push_back(std::move(d));
    };

    const TokIdx tokEnd = tokenEndIndex(tokens);

    // Collect literal byte ranges so hard tabs inside strings or byte literals are ignored.
    struct ByteRange
    {
        uint32_t start = 0;
        uint32_t end = 0;
    };
    std::vector<ByteRange> literalRanges;
    for (TokIdx idx = 1; idx < tokEnd; ++idx) {
        const TokenKind kind = tokens.kinds[idx];
        if (kind == TokenKind::StringLit || kind == TokenKind::ByteLit) {
            literalRanges.push_back(ByteRange{tokens.offsets[idx], tokens.offsets[idx] + tokens.lengths[idx]});
        }
    }

    auto insideLiteral = [&](uint32_t off) -> bool {
        auto it =
            std::upper_bound(literalRanges.begin(), literalRanges.end(), off, [](uint32_t pos, const ByteRange& r) {
                return pos < r.start;
            });
        if (it == literalRanges.begin()) {
            return false;
        }
        --it;
        return off >= it->start && off < it->end;
    };

    // 1. Line-based checks: trailing whitespace and hard tabs outside literals.
    {
        uint32_t lineStart = 0;
        while (lineStart <= len) {
            uint32_t lineEnd = lineStart;
            while (lineEnd < len && src[lineEnd] != '\n') {
                ++lineEnd;
            }
            uint32_t contentEnd = lineEnd;
            if (contentEnd > lineStart && src[contentEnd - 1U] == '\r') {
                --contentEnd;
            }

            uint32_t trimEnd = contentEnd;
            while (trimEnd > lineStart && (src[trimEnd - 1U] == ' ' || src[trimEnd - 1U] == '\t')) {
                --trimEnd;
            }

            if (trimEnd < contentEnd) {
                makeDiag(trimEnd, "W_LINT_TRAILING_WHITESPACE", "trailing whitespace at end of line", true,
                         LintEdit{trimEnd, contentEnd - trimEnd, ""});
            }

            for (uint32_t p = lineStart; p < trimEnd; ++p) {
                if (src[p] == '\t' && !insideLiteral(p)) {
                    makeDiag(p, "W_LINT_HARD_TAB", "hard tab character outside literal", true, LintEdit{p, 1U, "    "});
                }
            }

            if (lineEnd >= len) {
                break;
            }
            lineStart = lineEnd + 1U;
        }
    }

    // 2. Duplicate imports in the same module.
    if (fileRoot != kInvalidNode && fileRoot < ast.kinds.size() && ast.kinds[fileRoot] == NodeKind::File) {
        const uint32_t start = ast.a[fileRoot];
        const uint32_t count = ast.b[fileRoot];
        std::unordered_map<std::string, std::unordered_set<std::string>> seenImports;
        for (uint32_t i = 0; i < count; ++i) {
            const uint64_t idx = static_cast<uint64_t>(start) + static_cast<uint64_t>(i);
            if (idx >= ast.listPool.size()) {
                break;
            }
            const NodeId decl = ast.listPool[static_cast<size_t>(idx)];
            if (decl == kInvalidNode || decl >= ast.kinds.size() || ast.kinds[decl] != NodeKind::ImportDecl) {
                continue;
            }
            if (!evalDeclTargetAttrs(ast, strings, decl, target, nullptr)) {
                continue;
            }
            if (ast.names[decl] == kInvalidSym) {
                continue;
            }
            const std::string modPath(strings.view(ast.names[decl]));
            const std::string alias = (ast.a[decl] != kInvalidSym) ? std::string(strings.view(ast.a[decl]))
                                                                   : std::string(lastPathSegment(modPath));
            auto& aliasSet = seenImports[modPath];
            if (!aliasSet.empty()) {
                const bool exactDup = aliasSet.contains(alias);
                const Span sp = ast.spans[decl];
                bool fixable = false;
                LintEdit edit{};
                if (exactDup && sp.offset <= len && sp.offset + sp.length <= len) {
                    uint32_t delStart = sp.offset;
                    while (delStart > 0 && src[delStart - 1U] != '\n') {
                        --delStart;
                    }
                    uint32_t delEnd = sp.offset + sp.length;
                    while (delEnd < len && (src[delEnd] == ' ' || src[delEnd] == '\t' || src[delEnd] == '\r')) {
                        ++delEnd;
                    }
                    const bool prefixClean =
                        isWhitespaceOnly(std::string_view(src.data() + delStart, sp.offset - delStart));
                    const bool suffixEndsLine = (delEnd == len || src[delEnd] == '\n');
                    if (prefixClean && suffixEndsLine) {
                        if (delEnd < len && src[delEnd] == '\n') {
                            ++delEnd;
                        }
                        fixable = true;
                        edit = LintEdit{delStart, delEnd - delStart, ""};
                    }
                }
                makeDiag(sp.offset, "W_LINT_DUPLICATE_IMPORT", "duplicate import of module '" + modPath + "'", fixable,
                         std::move(edit));
            }
            aliasSet.insert(alias);
        }
    }

    // 3. Redundant boolean comparisons (token-balanced) and empty `else {}` blocks.
    for (NodeId n = 1; n < ast.kinds.size(); ++n) {
        const NodeKind kind = ast.kinds[n];
        if (kind == NodeKind::BinaryExpr && static_cast<TokenKind>(ast.c[n]) == TokenKind::EqEq) {
            const NodeId lhs = ast.a[n];
            const NodeId rhs = ast.b[n];
            const Span fullSpan = ast.spans[n];
            const uint32_t opOff = ast.d[n];
            const TokIdx opTok = findTokenStartingAt(tokens, tokEnd, opOff);
            if (opTok == 0 || tokens.kinds[opTok] != TokenKind::EqEq) {
                continue;
            }

            bool rhsBool = false;
            bool lhsBool = false;
            if (isBoolLiteral(ast, rhs, rhsBool)) {
                const Span lhsSpan = ast.spans[lhs];
                const Span rhsSpan = ast.spans[rhs];
                const TokIdx rhsTok = findTokenStartingAt(tokens, tokEnd, rhsSpan.offset);
                const TokIdx lhsFirstTok = findTokenStartingAt(tokens, tokEnd, lhsSpan.offset);
                const TokIdx lhsLastTok = findTokenEndingAt(tokens, tokEnd, lhsSpan.offset + lhsSpan.length);
                bool balanced = (rhsTok == opTok + 1U && lhsFirstTok != 0 && lhsLastTok != 0
                                 && lhsFirstTok <= lhsLastTok && lhsLastTok < opTok);
                if (balanced) {
                    for (TokIdx t = lhsLastTok + 1U; t < opTok; ++t) {
                        if (tokens.kinds[t] != TokenKind::RParen) {
                            balanced = false;
                            break;
                        }
                    }
                }
                TokIdx lhsStartTok = lhsFirstTok;
                if (balanced) {
                    int neededOpens = 0;
                    for (TokIdx t = opTok - 1U; t >= lhsFirstTok; --t) {
                        if (tokens.kinds[t] == TokenKind::RParen) {
                            ++neededOpens;
                        } else if (tokens.kinds[t] == TokenKind::LParen) {
                            --neededOpens;
                            if (neededOpens < 0) {
                                balanced = false;
                                break;
                            }
                        }
                        if (t == lhsFirstTok) {
                            break;
                        }
                    }
                    while (balanced && neededOpens > 0) {
                        if (lhsStartTok > 1U && tokens.kinds[lhsStartTok - 1U] == TokenKind::LParen) {
                            --lhsStartTok;
                            --neededOpens;
                        } else {
                            balanced = false;
                        }
                    }
                }

                if (balanced) {
                    const TokIdx lhsEndTok = opTok - 1U;
                    const uint32_t lhsStartByte = tokens.offsets[lhsStartTok];
                    const uint32_t lhsEndByte = tokens.offsets[lhsEndTok] + tokens.lengths[lhsEndTok];
                    const uint32_t rhsEndByte = tokens.offsets[rhsTok] + tokens.lengths[rhsTok];
                    if (rhsBool) {
                        makeDiag(lhsStartByte, "W_LINT_REDUNDANT_BOOL_CMP", "redundant boolean comparison '== true'",
                                 true, LintEdit{lhsEndByte, rhsEndByte - lhsEndByte, ""});
                    } else {
                        const std::string_view lhsText(src.data() + lhsStartByte, lhsEndByte - lhsStartByte);
                        const bool alreadyWrapped = hasSingleEnclosingParens(tokens, lhsStartTok, lhsEndTok);
                        std::string repl = (alreadyWrapped || isSimpleForNegation(ast, lhs))
                            ? ("!" + std::string(lhsText))
                            : ("!(" + std::string(lhsText) + ")");
                        makeDiag(lhsStartByte, "W_LINT_REDUNDANT_BOOL_CMP", "redundant boolean comparison '== false'",
                                 true, LintEdit{lhsStartByte, rhsEndByte - lhsStartByte, std::move(repl)});
                    }
                } else {
                    makeDiag(fullSpan.offset, "W_LINT_REDUNDANT_BOOL_CMP",
                             rhsBool ? "redundant boolean comparison '== true'"
                                     : "redundant boolean comparison '== false'",
                             false, LintEdit{});
                }
            } else if (isBoolLiteral(ast, lhs, lhsBool)) {
                const Span lhsSpan = ast.spans[lhs];
                const Span rhsSpan = ast.spans[rhs];
                const TokIdx lhsTok = findTokenStartingAt(tokens, tokEnd, lhsSpan.offset);
                const TokIdx rhsFirstTok = findTokenStartingAt(tokens, tokEnd, rhsSpan.offset);
                const TokIdx rhsLastTok = findTokenEndingAt(tokens, tokEnd, rhsSpan.offset + rhsSpan.length);
                bool balanced = (lhsTok != 0 && lhsTok + 1U == opTok && rhsFirstTok != 0 && rhsLastTok != 0
                                 && opTok < rhsFirstTok && rhsFirstTok <= rhsLastTok);
                if (balanced) {
                    for (TokIdx t = opTok + 1U; t < rhsFirstTok; ++t) {
                        if (tokens.kinds[t] != TokenKind::LParen) {
                            balanced = false;
                            break;
                        }
                    }
                }
                TokIdx rhsEndTok = rhsLastTok;
                if (balanced) {
                    int neededCloses = 0;
                    for (TokIdx t = opTok + 1U; t <= rhsLastTok; ++t) {
                        if (tokens.kinds[t] == TokenKind::LParen) {
                            ++neededCloses;
                        } else if (tokens.kinds[t] == TokenKind::RParen) {
                            --neededCloses;
                            if (neededCloses < 0) {
                                balanced = false;
                                break;
                            }
                        }
                    }
                    while (balanced && neededCloses > 0) {
                        if (rhsEndTok + 1U < tokEnd && tokens.kinds[rhsEndTok + 1U] == TokenKind::RParen) {
                            ++rhsEndTok;
                            --neededCloses;
                        } else {
                            balanced = false;
                        }
                    }
                }

                if (balanced) {
                    const TokIdx rhsStartTok = opTok + 1U;
                    const uint32_t lhsStartByte = tokens.offsets[lhsTok];
                    const uint32_t rhsStartByte = tokens.offsets[rhsStartTok];
                    const uint32_t rhsEndByte = tokens.offsets[rhsEndTok] + tokens.lengths[rhsEndTok];
                    if (lhsBool) {
                        makeDiag(lhsStartByte, "W_LINT_REDUNDANT_BOOL_CMP", "redundant boolean comparison 'true =='",
                                 true, LintEdit{lhsStartByte, rhsStartByte - lhsStartByte, ""});
                    } else {
                        const std::string_view rhsText(src.data() + rhsStartByte, rhsEndByte - rhsStartByte);
                        const bool alreadyWrapped = hasSingleEnclosingParens(tokens, rhsStartTok, rhsEndTok);
                        std::string repl = (alreadyWrapped || isSimpleForNegation(ast, rhs))
                            ? ("!" + std::string(rhsText))
                            : ("!(" + std::string(rhsText) + ")");
                        makeDiag(lhsStartByte, "W_LINT_REDUNDANT_BOOL_CMP", "redundant boolean comparison 'false =='",
                                 true, LintEdit{lhsStartByte, rhsEndByte - lhsStartByte, std::move(repl)});
                    }
                } else {
                    makeDiag(fullSpan.offset, "W_LINT_REDUNDANT_BOOL_CMP",
                             lhsBool ? "redundant boolean comparison 'true =='"
                                     : "redundant boolean comparison 'false =='",
                             false, LintEdit{});
                }
            }
        } else if (kind == NodeKind::IfExpr) {
            const NodeId thenBlk = ast.b[n];
            const NodeId elseBranch = ast.c[n];
            if (elseBranch == kInvalidNode || elseBranch >= ast.kinds.size()
                || ast.kinds[elseBranch] != NodeKind::Block) {
                continue;
            }
            if (ast.b[elseBranch] != 0) {
                continue;
            }
            const Span elseSpan = ast.spans[elseBranch];
            if (elseSpan.length < 2U || elseSpan.offset + elseSpan.length > len) {
                continue;
            }
            if (src[elseSpan.offset] != '{' || src[elseSpan.offset + elseSpan.length - 1U] != '}') {
                continue;
            }
            const std::string_view inside(src.data() + elseSpan.offset + 1U, elseSpan.length - 2U);
            if (!isWhitespaceOnly(inside)) {
                continue;
            }

            bool fixable = false;
            LintEdit edit{};
            if (thenBlk != kInvalidNode && thenBlk < ast.kinds.size()) {
                const Span thenSpan = ast.spans[thenBlk];
                const uint32_t thenEnd = thenSpan.offset + thenSpan.length;
                if (thenEnd <= elseSpan.offset) {
                    const std::string_view between(src.data() + thenEnd, elseSpan.offset - thenEnd);
                    // Verify only whitespace and the `else` keyword appear between the blocks.
                    const size_t elsePos = between.find("else");
                    if (elsePos != std::string_view::npos) {
                        const std::string_view beforeElse = between.substr(0, elsePos);
                        const std::string_view afterElse = between.substr(elsePos + 4U);
                        if (isWhitespaceOnly(beforeElse) && isWhitespaceOnly(afterElse)) {
                            fixable = true;
                            edit = LintEdit{thenEnd, (elseSpan.offset + elseSpan.length) - thenEnd, ""};
                        }
                    }
                }
            }
            makeDiag(elseSpan.offset, "W_LINT_EMPTY_ELSE", "empty 'else {}' block", fixable, std::move(edit));
        }
    }

    std::sort(out.begin(), out.end(), [](const LintDiagnostic& a, const LintDiagnostic& b) {
        if (a.line != b.line) {
            return a.line < b.line;
        }
        if (a.col != b.col) {
            return a.col < b.col;
        }
        return a.code < b.code;
    });

    return result;
}

} // namespace LinterDetail

LintFileResult lintStriaSource(std::string_view filePath, std::string_view content, bool applyFixes, TargetInfo target)
{
    LintFileResult res;
    res.updatedContent = std::string(content);

    if (!applyFixes) {
        auto pass = LinterDetail::runSingleLintPass(filePath, content, target);
        res.hasSyntaxErrors = pass.hasSyntaxErrors;
        res.diagnostics = std::move(pass.diagnostics);
        return res;
    }

    for (int passIdx = 0; passIdx < 4; ++passIdx) {
        auto pass = LinterDetail::runSingleLintPass(filePath, res.updatedContent, target);
        if (pass.hasSyntaxErrors) {
            res.hasSyntaxErrors = true;
            res.diagnostics = std::move(pass.diagnostics);
            if (passIdx == 0) {
                res.contentChanged = false;
                res.fixedCount = 0;
            }
            return res;
        }
        auto& passDiags = pass.diagnostics;
        std::vector<size_t> fixIndices;
        for (size_t i = 0; i < passDiags.size(); ++i) {
            if (passDiags[i].fixable) {
                fixIndices.push_back(i);
            }
        }
        if (fixIndices.empty()) {
            res.diagnostics = std::move(passDiags);
            return res;
        }

        std::sort(fixIndices.begin(), fixIndices.end(), [&](size_t a, size_t b) {
            const auto& ea = passDiags[a].edit;
            const auto& eb = passDiags[b].edit;
            if (ea.offset != eb.offset) {
                return ea.offset < eb.offset;
            }
            return ea.length > eb.length;
        });

        std::vector<size_t> selected;
        uint32_t lastEnd = 0;
        for (size_t idx : fixIndices) {
            const auto& e = passDiags[idx].edit;
            if (e.offset + e.length > res.updatedContent.size()) {
                continue;
            }
            if (!selected.empty() && e.offset < lastEnd) {
                continue;
            }
            selected.push_back(idx);
            lastEnd = e.offset + e.length;
        }

        if (selected.empty()) {
            res.diagnostics = std::move(passDiags);
            return res;
        }

        for (auto it = selected.rbegin(); it != selected.rend(); ++it) {
            const auto& e = passDiags[*it].edit;
            res.updatedContent.replace(e.offset, e.length, e.replacement);
            ++res.fixedCount;
            res.contentChanged = true;
        }
    }

    auto finalPass = LinterDetail::runSingleLintPass(filePath, res.updatedContent, target);
    res.hasSyntaxErrors = finalPass.hasSyntaxErrors;
    res.diagnostics = std::move(finalPass.diagnostics);
    return res;
}

std::string renderLintHuman(const std::vector<LintDiagnostic>& diags, bool dryRun)
{
    std::ostringstream oss;
    for (const auto& d : diags) {
        oss << d.file << ':' << d.line << ':' << d.col << ": " << d.severity << " [" << d.code << "]: " << d.message;
        if (dryRun && d.fixable) {
            oss << " (autofix available)";
        }
        oss << '\n';
    }
    return oss.str();
}

std::string renderLintJson(const std::vector<LintDiagnostic>& diags, uint32_t fixedCount, bool dryRun, bool ok)
{
    std::string out = "{\"ok\":";
    out += ok ? "true" : "false";
    out += ",\"fixed\":" + std::to_string(fixedCount);
    out += ",\"dry_run\":";
    out += dryRun ? "true" : "false";
    out += ",\"diagnostics\":[";
    for (size_t i = 0; i < diags.size(); ++i) {
        if (i > 0U) {
            out.push_back(',');
        }
        const auto& d = diags[i];
        out += "{\"file\":";
        appendJsonString(out, d.file);
        out += ",\"line\":" + std::to_string(d.line);
        out += ",\"col\":" + std::to_string(d.col);
        out += ",\"code\":";
        appendJsonString(out, d.code);
        out += ",\"severity\":";
        appendJsonString(out, d.severity);
        out += ",\"message\":";
        appendJsonString(out, d.message);
        out += ",\"fixable\":";
        out += d.fixable ? "true" : "false";
        out += ",\"fixed\":";
        out += d.fixed ? "true" : "false";
        if (d.fixable) {
            out += ",\"replacement\":";
            appendJsonString(out, d.edit.replacement);
        }
        out.push_back('}');
    }
    out += "]}\n";
    return out;
}

} // namespace Stria
