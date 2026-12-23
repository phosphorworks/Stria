// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Parser.h"

#include <string>
#include <vector>

namespace Stria {

namespace {

enum class PrecFamily : uint8_t {
    None = 0,
    Mul,
    Add,
    Bitwise,
    Range,
    Cmp,
    And,
    Or,
};

struct BinOpInfo
{
    uint8_t prec = 0; // higher binds tighter (levels 3..8 inverted: Mul=6 .. Logical=1)
    PrecFamily family = PrecFamily::None;
};

BinOpInfo binOpInfo(TokenKind k)
{
    switch (k) {
    case TokenKind::Star:
    case TokenKind::Slash:
    case TokenKind::Percent:
    case TokenKind::StarPercent:
        return {6, PrecFamily::Mul};
    case TokenKind::Plus:
    case TokenKind::Minus:
    case TokenKind::PlusPercent:
    case TokenKind::MinusPercent:
    case TokenKind::PlusPipe:
    case TokenKind::MinusPipe:
        return {5, PrecFamily::Add};
    case TokenKind::Amp:
    case TokenKind::Pipe:
    case TokenKind::Caret:
    case TokenKind::Shl:
    case TokenKind::Shr:
        return {4, PrecFamily::Bitwise};
    case TokenKind::DotDot:
    case TokenKind::DotDotEq:
        return {3, PrecFamily::Range};
    case TokenKind::EqEq:
    case TokenKind::BangEq:
    case TokenKind::Lt:
    case TokenKind::LtEq:
    case TokenKind::Gt:
    case TokenKind::GtEq:
        return {2, PrecFamily::Cmp};
    case TokenKind::KwAnd:
        return {1, PrecFamily::And};
    case TokenKind::KwOr:
        return {1, PrecFamily::Or};
    default:
        return {0, PrecFamily::None};
    }
}

bool familiesConflict(PrecFamily parent, PrecFamily child)
{
    if (parent == PrecFamily::None || child == PrecFamily::None) {
        return false;
    }
    // Bitwise/Shift cannot mix with Mul, Add, or Cmp without ().
    if (parent == PrecFamily::Bitwise
        && (child == PrecFamily::Mul || child == PrecFamily::Add || child == PrecFamily::Cmp)) {
        return true;
    }
    if (child == PrecFamily::Bitwise
        && (parent == PrecFamily::Mul || parent == PrecFamily::Add || parent == PrecFamily::Cmp)) {
        return true;
    }
    // Logical `and` and `or` cannot mix without ().
    if ((parent == PrecFamily::And && child == PrecFamily::Or)
        || (parent == PrecFamily::Or && child == PrecFamily::And)) {
        return true;
    }
    // Comparison and Range are non-chaining.
    if (parent == PrecFamily::Cmp && child == PrecFamily::Cmp) {
        return true;
    }
    if (parent == PrecFamily::Range && child == PrecFamily::Range) {
        return true;
    }
    return false;
}

class Parser
{
public:
    Parser(const TokenPool& tokens, const SourceManager& sources, StringPool& strings, AstPool& ast, DiagSink& diags)
        : m_tokens(tokens)
        , m_sources(sources)
        , m_strings(strings)
        , m_ast(ast)
        , m_diags(diags)
        , m_pos(1)
    {
    }

    NodeId parseRoot()
    {
        const Span startSpan = curSpan();
        std::vector<NodeId> items;

        SymId modSym = kInvalidSym;
        if (check(TokenKind::KwModule)) {
            advance();
            modSym = parseModPath();
        } else {
            errorHere("E_PARSE_EXPECTED_MODULE", "expected 'module <path>' at start of file");
        }

        while (!atEof()) {
            if (check(TokenKind::KwImport) || check(TokenKind::KwCImport) || check(TokenKind::KwCppImport)) {
                items.push_back(parseImportDecl());
            } else {
                const TokIdx before = m_pos;
                items.push_back(parseTopDecl());
                if (m_pos == before && !atEof()) {
                    advance(); // Guarantee forward progress on syntax recovery.
                }
            }
        }

        const NodeList list = m_ast.addList(items);
        return m_ast.add(NodeKind::File, mergeSpans(startSpan, prevSpan()), modSym, 0, list.start, list.count);
    }

private:
    const TokenPool& m_tokens;
    const SourceManager& m_sources;
    StringPool& m_strings;
    AstPool& m_ast;
    DiagSink& m_diags;
    TokIdx m_pos;

    TokenKind peek(uint32_t delta = 0) const
    {
        const TokIdx idx = m_pos + delta;
        if (idx >= m_tokens.kinds.size()) {
            return TokenKind::Eof;
        }
        return m_tokens.kinds[idx];
    }

    bool atEof() const
    {
        return peek(0) == TokenKind::Eof;
    }
    bool check(TokenKind k) const
    {
        return peek(0) == k;
    }
    bool checkNext(TokenKind k) const
    {
        return peek(1) == k;
    }

    bool checkIdentText(std::string_view text, uint32_t delta = 0) const
    {
        if (peek(delta) != TokenKind::Ident) {
            return false;
        }
        return m_strings.view(m_tokens.syms[m_pos + delta]) == text;
    }

    Span curSpan() const
    {
        const TokIdx idx = (m_pos < m_tokens.kinds.size()) ? m_pos : static_cast<TokIdx>(m_tokens.kinds.size() - 1);
        return m_tokens.spanOf(idx);
    }

    Span prevSpan() const
    {
        const TokIdx idx = (m_pos > 1) ? (m_pos - 1) : 1;
        return m_tokens.spanOf(idx);
    }

    static Span mergeSpans(Span a, Span b)
    {
        if (a.file == kInvalidFile)
            return b;
        if (b.file == kInvalidFile)
            return a;
        const uint32_t end =
            (b.offset + b.length > a.offset + a.length) ? (b.offset + b.length) : (a.offset + a.length);
        return Span{a.file, a.offset, end - a.offset};
    }

    TokIdx advance()
    {
        const TokIdx cur = m_pos;
        if (!atEof()) {
            ++m_pos;
        }
        return cur;
    }

    bool match(TokenKind k)
    {
        if (check(k)) {
            advance();
            return true;
        }
        return false;
    }

    bool expect(TokenKind k, const char* context)
    {
        if (check(k)) {
            advance();
            return true;
        }
        errorHere("E_PARSE_EXPECTED",
                  std::string("expected ") + tokenKindName(k) + " " + context + ", found " + tokenKindName(peek()));
        return false;
    }

    void errorHere(std::string code, std::string msg, std::string hint = {})
    {
        m_diags.error(std::move(code), curSpan(), std::move(msg), std::move(hint));
    }

    void emitPrior(std::string code, Span sp, std::string msg, std::string hint, std::string fixDesc,
                   std::string replacement = {})
    {
        Diagnostic d;
        d.code = std::move(code);
        d.severity = Severity::Error;
        d.span = sp;
        d.message = std::move(msg);
        d.hint = std::move(hint);
        Fix f;
        f.description = std::move(fixDesc);
        if (!replacement.empty()) {
            f.confidence = "machine_applicable";
            f.edits.push_back(TextEdit{sp, std::move(replacement)});
        } else {
            f.confidence = "structural_hint";
        }
        d.fixes.push_back(std::move(f));
        m_diags.emit(std::move(d));
    }

    SymId parseModPath()
    {
        std::string full;
        if (check(TokenKind::Ident)) {
            full += m_strings.view(m_tokens.syms[advance()]);
        } else {
            errorHere("E_PARSE_EXPECTED_IDENT", "expected module path identifier");
            return kInvalidSym;
        }
        while (match(TokenKind::Slash)) {
            full.push_back('/');
            if (check(TokenKind::Ident)) {
                full += m_strings.view(m_tokens.syms[advance()]);
            } else {
                errorHere("E_PARSE_EXPECTED_IDENT", "expected identifier after '/' in module path");
                break;
            }
        }
        return m_strings.intern(full);
    }

    SymId parseQualifiedPath(Span& spanOut)
    {
        spanOut = curSpan();
        std::string full;
        if (check(TokenKind::Ident)) {
            full += m_strings.view(m_tokens.syms[advance()]);
        } else {
            errorHere("E_PARSE_EXPECTED_IDENT", "expected identifier in path");
            return kInvalidSym;
        }
        while (check(TokenKind::Dot) && checkNext(TokenKind::Ident)) {
            advance();
            full.push_back('.');
            full += m_strings.view(m_tokens.syms[advance()]);
        }
        spanOut = mergeSpans(spanOut, prevSpan());
        return m_strings.intern(full);
    }

    NodeId parseImportDecl()
    {
        const Span start = curSpan();
        const TokenKind kw = peek();
        advance();
        SymId target = kInvalidSym;
        SymId alias = kInvalidSym;
        NodeKind nk = NodeKind::ImportDecl;
        if (kw == TokenKind::KwImport) {
            target = parseModPath();
            if (match(TokenKind::KwAs)) {
                if (check(TokenKind::Ident)) {
                    alias = m_tokens.syms[advance()];
                } else {
                    errorHere("E_PARSE_EXPECTED_IDENT", "expected alias after 'as'");
                }
            }
        } else {
            nk = (kw == TokenKind::KwCImport) ? NodeKind::CImportDecl : NodeKind::CppImportDecl;
            if (check(TokenKind::StringLit)) {
                target = m_tokens.syms[advance()];
            } else {
                errorHere("E_PARSE_EXPECTED_STRING", "expected header string literal");
            }
            if (expect(TokenKind::KwAs, "after header import")) {
                if (check(TokenKind::Ident)) {
                    alias = m_tokens.syms[advance()];
                } else {
                    errorHere("E_PARSE_EXPECTED_IDENT", "expected alias identifier after 'as'");
                }
            }
        }
        return m_ast.add(nk, mergeSpans(start, prevSpan()), target, 0, alias);
    }

    std::vector<NodeId> parseAttrs()
    {
        std::vector<NodeId> attrs;
        while (check(TokenKind::At)) {
            const Span start = curSpan();
            advance();
            SymId name = kInvalidSym;
            if (check(TokenKind::Ident)) {
                name = m_tokens.syms[advance()];
            } else if (check(TokenKind::KwCold)) {
                name = m_strings.intern("cold");
                advance();
            } else {
                errorHere("E_PARSE_EXPECTED_IDENT", "expected attribute name after '@'");
            }
            std::vector<NodeId> args;
            if (match(TokenKind::LParen)) {
                while (!check(TokenKind::RParen) && !atEof()) {
                    if (check(TokenKind::Ident) && checkNext(TokenKind::Eq)) {
                        advance();
                        advance();
                    }
                    args.push_back(parseExpr(false));
                    if (!match(TokenKind::Comma)) {
                        break;
                    }
                }
                expect(TokenKind::RParen, "closing attribute arguments");
            }
            const NodeList list = m_ast.addList(args);
            attrs.push_back(m_ast.add(NodeKind::Attr, mergeSpans(start, prevSpan()), name, 0, list.start, list.count));
        }
        return attrs;
    }

    NodeId parseTopDecl()
    {
        const Span start = curSpan();
        const auto attrs = parseAttrs();
        (void)attrs; // Stored in AST pool; attached to decls in later sema pass.

        uint32_t flagBits = 0;
        if (match(TokenKind::KwPub)) {
            flagBits |= kFlagPub;
        }

        // Prior-aware checks for common Rust/C++ top-level mistakes.
        if (checkIdentText("impl")) {
            emitPrior("E_PRIOR_TRAIT_IMPL", curSpan(), "Stria has no 'impl' blocks or traits",
                      "define plain module functions `fn op(inout x: T)` in the type's defining module",
                      "replace 'impl' block with plain module functions");
            advance();
            skipBalancedBraces();
            return m_ast.add(NodeKind::ErrorNode, mergeSpans(start, prevSpan()));
        }
        if (checkIdentText("async") && checkNext(TokenKind::KwFn)) {
            emitPrior("E_PRIOR_ASYNC", curSpan(), "Stria has no 'async fn'",
                      "use structured concurrency (`scope |s|` / `Table.par_each`) and channels",
                      "remove 'async' keyword", "");
            advance();
        }

        switch (peek()) {
        case TokenKind::KwFn:
            return parseFnDecl(flagBits, true);
        case TokenKind::KwView:
            if (checkNext(TokenKind::KwStruct)) {
                advance();
                return parseStructDecl(flagBits | kFlagView);
            }
            break;
        case TokenKind::KwLinear:
            if (checkNext(TokenKind::KwStruct)) {
                advance();
                return parseStructDecl(flagBits | kFlagLinear);
            }
            if (checkNext(TokenKind::KwEnum)) {
                advance();
                return parseEnumDecl(flagBits | kFlagLinear);
            }
            break;
        case TokenKind::KwStruct:
            return parseStructDecl(flagBits);
        case TokenKind::KwTable:
            return parseTableDecl(flagBits);
        case TokenKind::KwEnum:
            return parseEnumDecl(flagBits);
        case TokenKind::KwType:
            return parseTypeDecl(flagBits);
        case TokenKind::KwPar:
            if (checkNext(TokenKind::KwCap)) {
                advance();
                return parseCapDecl(flagBits | kFlagPar);
            }
            break;
        case TokenKind::KwCap:
            return parseCapDecl(flagBits);
        case TokenKind::KwCapset:
            return parseCapsetDecl(flagBits);
        case TokenKind::KwConst:
            return parseConstDecl(flagBits);
        case TokenKind::KwTest:
            return parseTestDecl(flagBits);
        case TokenKind::KwOverlay:
            return parseOverlayDecl(flagBits);
        default:
            break;
        }

        errorHere("E_PARSE_EXPECTED_DECL",
                  std::string("expected top-level declaration, found ") + tokenKindName(peek()));
        advance();
        return m_ast.add(NodeKind::ErrorNode, mergeSpans(start, prevSpan()));
    }

    void skipBalancedBraces()
    {
        while (!atEof() && !check(TokenKind::LBrace)) {
            advance();
        }
        if (!match(TokenKind::LBrace)) {
            return;
        }
        uint32_t depth = 1;
        while (!atEof() && depth > 0) {
            if (check(TokenKind::LBrace)) {
                ++depth;
            } else if (check(TokenKind::RBrace)) {
                --depth;
            }
            advance();
        }
    }

    std::vector<NodeId> parseGenParams()
    {
        std::vector<NodeId> params;
        if (!match(TokenKind::LBracket)) {
            return params;
        }
        while (!check(TokenKind::RBracket) && !atEof()) {
            const Span start = curSpan();
            uint32_t f = 0;
            if (match(TokenKind::KwConst)) {
                f |= kFlagConst;
                const SymId name = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
                expect(TokenKind::Colon, "in const generic parameter");
                const NodeId ty = parseType(false);
                params.push_back(m_ast.add(NodeKind::GenParam, mergeSpans(start, prevSpan()), name, f, ty));
            } else {
                if (match(TokenKind::KwErr)) {
                    f |= kFlagErr;
                } else if (match(TokenKind::KwLinear)) {
                    f |= kFlagLinear;
                }
                const SymId name = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
                if (name == kInvalidSym) {
                    errorHere("E_PARSE_EXPECTED_IDENT", "expected generic parameter name");
                }
                if (match(TokenKind::Colon)) {
                    do {
                        if (check(TokenKind::Ident)) {
                            advance();
                        } else {
                            errorHere("E_PARSE_EXPECTED_IDENT", "expected bound name");
                            break;
                        }
                    } while (match(TokenKind::Plus));
                }
                NodeId defTy = kInvalidNode;
                if (match(TokenKind::Eq)) {
                    defTy = parseType(false);
                }
                params.push_back(m_ast.add(NodeKind::GenParam, mergeSpans(start, prevSpan()), name, f, defTy));
            }
            if (!match(TokenKind::Comma)) {
                break;
            }
        }
        expect(TokenKind::RBracket, "closing generic parameters");
        return params;
    }

    NodeId parseFnDecl(uint32_t flagBits, bool requireBody)
    {
        const Span start = curSpan();
        expect(TokenKind::KwFn, "at function declaration");
        SymId name = kInvalidSym;
        if (check(TokenKind::Ident)) {
            name = m_tokens.syms[advance()];
        } else {
            errorHere("E_PARSE_EXPECTED_IDENT", "expected function name");
        }

        std::vector<NodeId> items = parseGenParams();

        if (expect(TokenKind::LParen, "starting parameter list")) {
            while (!check(TokenKind::RParen) && !atEof()) {
                const Span pStart = curSpan();
                uint32_t pFlags = 0;
                if (match(TokenKind::KwIn)) {
                    pFlags |= kFlagIn;
                } else if (match(TokenKind::KwInout)) {
                    pFlags |= kFlagInout;
                } else if (match(TokenKind::KwMove)) {
                    pFlags |= kFlagMove;
                }
                const SymId pName = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
                if (pName == kInvalidSym) {
                    errorHere("E_PARSE_EXPECTED_IDENT", "expected parameter name");
                    break;
                }
                expect(TokenKind::Colon, "after parameter name");
                const NodeId pTy = parseType(false);
                items.push_back(m_ast.add(NodeKind::Param, mergeSpans(pStart, prevSpan()), pName, pFlags, pTy));
                if (!match(TokenKind::Comma)) {
                    break;
                }
            }
            expect(TokenKind::RParen, "closing parameter list");
        }

        NodeId retTy = kInvalidNode;
        if (match(TokenKind::Arrow)) {
            retTy = parseType(true);
        }

        parseNeedsClause(items);
        parseFailsClause(items);

        while (check(TokenKind::KwRequires) || check(TokenKind::KwEnsures)) {
            const Span cStart = curSpan();
            const bool isReq = check(TokenKind::KwRequires);
            advance();
            expect(TokenKind::LParen, "after contract keyword");
            const NodeId expr = parseExpr(false);
            expect(TokenKind::RParen, "closing contract expression");
            items.push_back(m_ast.add(NodeKind::Contract, mergeSpans(cStart, prevSpan()),
                                      m_strings.intern(isReq ? "requires" : "ensures"), 0, expr));
        }

        NodeId body = kInvalidNode;
        if (requireBody) {
            body = parseBlock();
        }

        const NodeList list = m_ast.addList(items);
        return m_ast.add(NodeKind::FnDecl, mergeSpans(start, prevSpan()), name, flagBits, list.start, list.count, retTy,
                         body);
    }

    void parseNeedsClause(std::vector<NodeId>& out)
    {
        if (!match(TokenKind::KwNeeds)) {
            return;
        }
        do {
            Span sp{};
            const SymId capPath = parseQualifiedPath(sp);
            out.push_back(m_ast.add(NodeKind::TypePath, sp, capPath));
        } while (match(TokenKind::Comma));
    }

    void parseFailsClause(std::vector<NodeId>& out)
    {
        if (!match(TokenKind::KwFails)) {
            return;
        }
        do {
            out.push_back(parseType(false));
        } while (match(TokenKind::Pipe));
    }

    NodeId parseStructDecl(uint32_t flagBits)
    {
        const Span start = curSpan();
        expect(TokenKind::KwStruct, "at struct declaration");
        const SymId name = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
        if (name == kInvalidSym) {
            errorHere("E_PARSE_EXPECTED_IDENT", "expected struct name");
        }
        std::vector<NodeId> fields = parseGenParams();
        if (expect(TokenKind::LBrace, "opening struct body")) {
            while (!check(TokenKind::RBrace) && !atEof()) {
                const Span fStart = curSpan();
                const SymId fName = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
                if (fName == kInvalidSym) {
                    errorHere("E_PARSE_EXPECTED_IDENT", "expected field name");
                    break;
                }
                expect(TokenKind::Colon, "after field name");
                const NodeId fTy = parseType(false);
                fields.push_back(m_ast.add(NodeKind::FieldDecl, mergeSpans(fStart, prevSpan()), fName, 0, fTy));
                if (!match(TokenKind::Comma)) {
                    break;
                }
            }
            expect(TokenKind::RBrace, "closing struct body");
        }
        const NodeList list = m_ast.addList(fields);
        return m_ast.add(NodeKind::StructDecl, mergeSpans(start, prevSpan()), name, flagBits, list.start, list.count);
    }

    NodeId parseTableDecl(uint32_t flagBits)
    {
        const Span start = curSpan();
        expect(TokenKind::KwTable, "at table declaration");
        const SymId name = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
        if (name == kInvalidSym) {
            errorHere("E_PARSE_EXPECTED_IDENT", "expected table name");
        }
        std::vector<NodeId> cols;
        if (expect(TokenKind::LBrace, "opening table body")) {
            while (!check(TokenKind::RBrace) && !atEof()) {
                const Span cStart = curSpan();
                uint32_t cFlags = 0;
                if (match(TokenKind::KwCold)) {
                    cFlags |= kFlagCold;
                }
                const SymId cName = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
                if (cName == kInvalidSym) {
                    errorHere("E_PARSE_EXPECTED_IDENT", "expected column name");
                    break;
                }
                expect(TokenKind::Colon, "after column name");
                const NodeId cTy = parseType(false);
                cols.push_back(m_ast.add(NodeKind::ColDecl, mergeSpans(cStart, prevSpan()), cName, cFlags, cTy));
                if (!match(TokenKind::Comma)) {
                    break;
                }
            }
            expect(TokenKind::RBrace, "closing table body");
        }
        const NodeList list = m_ast.addList(cols);
        return m_ast.add(NodeKind::TableDecl, mergeSpans(start, prevSpan()), name, flagBits, list.start, list.count);
    }

    NodeId parseEnumDecl(uint32_t flagBits)
    {
        const Span start = curSpan();
        expect(TokenKind::KwEnum, "at enum declaration");
        const SymId name = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
        std::vector<NodeId> variants = parseGenParams();
        if (match(TokenKind::Colon)) {
            if (check(TokenKind::Ident)) {
                advance();
            } else {
                errorHere("E_PARSE_EXPECTED_IDENT", "expected enum integer representation type");
            }
        }
        if (expect(TokenKind::LBrace, "opening enum body")) {
            while (!check(TokenKind::RBrace) && !atEof()) {
                const Span vStart = curSpan();
                const SymId vName = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
                if (vName == kInvalidSym) {
                    errorHere("E_PARSE_EXPECTED_IDENT", "expected variant name");
                    break;
                }
                std::vector<NodeId> payload;
                if (match(TokenKind::LParen)) {
                    while (!check(TokenKind::RParen) && !atEof()) {
                        payload.push_back(parseType(false));
                        if (!match(TokenKind::Comma)) {
                            break;
                        }
                    }
                    expect(TokenKind::RParen, "closing variant payload");
                }
                const NodeList pl = m_ast.addList(payload);
                variants.push_back(
                    m_ast.add(NodeKind::Variant, mergeSpans(vStart, prevSpan()), vName, 0, pl.start, pl.count));
                if (!match(TokenKind::Comma)) {
                    break;
                }
            }
            expect(TokenKind::RBrace, "closing enum body");
        }
        const NodeList list = m_ast.addList(variants);
        return m_ast.add(NodeKind::EnumDecl, mergeSpans(start, prevSpan()), name, flagBits, list.start, list.count);
    }

    NodeId parseTypeDecl(uint32_t flagBits)
    {
        const Span start = curSpan();
        expect(TokenKind::KwType, "at type declaration");
        const SymId name = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
        (void)parseGenParams();
        expect(TokenKind::Eq, "in type declaration");
        if (match(TokenKind::KwDistinct)) {
            flagBits |= kFlagDistinct;
        }
        const NodeId target = parseType(false);
        return m_ast.add(NodeKind::TypeDecl, mergeSpans(start, prevSpan()), name, flagBits, target);
    }

    NodeId parseCapDecl(uint32_t flagBits)
    {
        const Span start = curSpan();
        expect(TokenKind::KwCap, "at capability declaration");
        const SymId name = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
        std::vector<NodeId> sigs;
        if (expect(TokenKind::LBrace, "opening cap body")) {
            while (!check(TokenKind::RBrace) && !atEof()) {
                (void)parseAttrs();
                uint32_t mFlags = 0;
                if (match(TokenKind::KwMut)) {
                    mFlags |= kFlagMut;
                }
                if (check(TokenKind::KwFn)) {
                    sigs.push_back(parseFnDecl(mFlags, false));
                } else {
                    errorHere("E_PARSE_EXPECTED_FN", "expected method signature inside 'cap'");
                    advance();
                }
            }
            expect(TokenKind::RBrace, "closing cap body");
        }
        const NodeList list = m_ast.addList(sigs);
        return m_ast.add(NodeKind::CapDecl, mergeSpans(start, prevSpan()), name, flagBits, list.start, list.count);
    }

    NodeId parseCapsetDecl(uint32_t flagBits)
    {
        const Span start = curSpan();
        expect(TokenKind::KwCapset, "at capset declaration");
        const SymId name = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
        expect(TokenKind::Eq, "in capset declaration");
        std::vector<NodeId> members;
        do {
            Span sp{};
            const SymId p = parseQualifiedPath(sp);
            members.push_back(m_ast.add(NodeKind::TypePath, sp, p));
        } while (match(TokenKind::Comma));
        const NodeList list = m_ast.addList(members);
        return m_ast.add(NodeKind::CapsetDecl, mergeSpans(start, prevSpan()), name, flagBits, list.start, list.count);
    }

    NodeId parseConstDecl(uint32_t flagBits)
    {
        const Span start = curSpan();
        expect(TokenKind::KwConst, "at const declaration");
        const SymId name = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
        expect(TokenKind::Colon, "in const declaration");
        const NodeId ty = parseType(false);
        expect(TokenKind::Eq, "in const declaration");
        const NodeId val = parseExpr(false);
        return m_ast.add(NodeKind::ConstDecl, mergeSpans(start, prevSpan()), name, flagBits, ty, val);
    }

    NodeId parseTestDecl(uint32_t flagBits)
    {
        const Span start = curSpan();
        expect(TokenKind::KwTest, "at test declaration");
        const SymId name = check(TokenKind::StringLit) ? m_tokens.syms[advance()] : kInvalidSym;
        if (name == kInvalidSym) {
            errorHere("E_PARSE_EXPECTED_STRING", "expected test name string literal");
        }
        const NodeId body = parseBlock();
        return m_ast.add(NodeKind::TestDecl, mergeSpans(start, prevSpan()), name, flagBits, body);
    }

    NodeId parseOverlayDecl(uint32_t flagBits)
    {
        const Span start = curSpan();
        expect(TokenKind::KwOverlay, "at overlay declaration");
        if (checkIdentText("cpp")) {
            flagBits |= kFlagCpp;
            advance();
        } else if (checkIdentText("c")) {
            advance();
        } else {
            errorHere("E_PARSE_EXPECTED", "expected 'c' or 'cpp' after 'overlay'");
        }
        const SymId hdr = check(TokenKind::StringLit) ? m_tokens.syms[advance()] : kInvalidSym;
        if (hdr == kInvalidSym) {
            errorHere("E_PARSE_EXPECTED_STRING", "expected header string literal in overlay");
        }
        std::vector<NodeId> items;
        if (expect(TokenKind::LBrace, "opening overlay block")) {
            while (!check(TokenKind::RBrace) && !atEof()) {
                const Span iStart = curSpan();
                if (check(TokenKind::KwFn) || check(TokenKind::KwStruct) || check(TokenKind::KwEnum)
                    || check(TokenKind::KwConst) || checkIdentText("dispatch")) {
                    advance();
                    const SymId iName = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
                    // Consume balanced overlay_tok until terminating ';'.
                    uint32_t braceDepth = 0;
                    while (!atEof()) {
                        if (check(TokenKind::LBrace)) {
                            ++braceDepth;
                            advance();
                        } else if (check(TokenKind::RBrace)) {
                            if (braceDepth == 0) {
                                break;
                            }
                            --braceDepth;
                            advance();
                        } else if (check(TokenKind::Semi) && braceDepth == 0) {
                            advance();
                            break;
                        } else {
                            advance();
                        }
                    }
                    items.push_back(m_ast.add(NodeKind::OverlayItem, mergeSpans(iStart, prevSpan()), iName));
                } else {
                    errorHere("E_PARSE_EXPECTED",
                              "expected overlay item ('fn', 'struct', 'enum', 'const', 'dispatch')");
                    advance();
                }
            }
            expect(TokenKind::RBrace, "closing overlay block");
        }
        const NodeList list = m_ast.addList(items);
        return m_ast.add(NodeKind::OverlayDecl, mergeSpans(start, prevSpan()), hdr, flagBits, list.start, list.count);
    }

    // Strict LL(1) type grammar.
    NodeId parseType(bool inRetType)
    {
        const Span start = curSpan();

        // Prior-aware check for Rust `&T` / `&mut T` in type position.
        if (check(TokenKind::Amp)) {
            const bool isMut = checkNext(TokenKind::KwMut);
            const Span sp = isMut ? mergeSpans(curSpan(), m_tokens.spanOf(m_pos + 1)) : curSpan();
            emitPrior(
                "E_PRIOR_RUST_AMP_MUT", sp, isMut ? "Stria has no '&mut T' references" : "Stria has no '&T' references",
                "use `inout x: T` for mutable borrows or `view [T]`/`view mut [T]` for slices",
                isMut ? "replace '&mut' with 'inout' or 'view mut'" : "remove '&' (parameters borrow by default)");
            advance();
            if (isMut)
                advance();
            return parseType(inRetType);
        }

        // view [ "(" IDENT ")" ] [ "mut" ] ( "[" type "]" | path [ "[" type_arg... "]" ] )
        if (match(TokenKind::KwView)) {
            uint32_t f = kFlagView;
            SymId originParam = kInvalidSym;
            if (match(TokenKind::LParen)) {
                if (check(TokenKind::Ident)) {
                    originParam = m_tokens.syms[advance()];
                } else {
                    errorHere("E_PARSE_EXPECTED_IDENT", "expected origin parameter name inside 'view(...)'");
                }
                expect(TokenKind::RParen, "closing 'view(...)'");
            }
            if (match(TokenKind::KwMut)) {
                f |= kFlagMut;
            }
            NodeId inner = kInvalidNode;
            if (match(TokenKind::LBracket)) {
                inner = parseType(false);
                expect(TokenKind::RBracket, "closing view slice type");
            } else {
                inner = parseTypePath();
            }
            return m_ast.add(NodeKind::TypeView, mergeSpans(start, prevSpan()), originParam, f, inner);
        }

        // "[" type [ ";" expr ] "]"
        if (match(TokenKind::LBracket)) {
            const NodeId elem = parseType(false);
            NodeId lenExpr = kInvalidNode;
            if (match(TokenKind::Semi)) {
                lenExpr = parseExpr(false);
            }
            expect(TokenKind::RBracket, "closing array type");
            return m_ast.add(NodeKind::TypeArray, mergeSpans(start, prevSpan()), kInvalidSym, 0, elem, lenExpr);
        }

        // "(" [ type { "," type } [ "," ] ] ")"
        if (match(TokenKind::LParen)) {
            std::vector<NodeId> elems;
            while (!check(TokenKind::RParen) && !atEof()) {
                elems.push_back(parseType(false));
                if (!match(TokenKind::Comma)) {
                    break;
                }
            }
            expect(TokenKind::RParen, "closing tuple/grouped type");
            const NodeList list = m_ast.addList(elems);
            return m_ast.add(NodeKind::TypeTuple, mergeSpans(start, prevSpan()), kInvalidSym, 0, list.start,
                             list.count);
        }

        // fn_type: { attr } ( "fn" ["mut"] | "par" "fn" ["once"] | "own" "fn" ["mut"|"once"] ) ...
        if (check(TokenKind::At) || check(TokenKind::KwFn) || check(TokenKind::KwPar) || check(TokenKind::KwOwn)) {
            (void)parseAttrs();
            uint32_t f = 0;
            if (match(TokenKind::KwPar)) {
                f |= kFlagPar;
                expect(TokenKind::KwFn, "after 'par' in function type");
                if (match(TokenKind::KwOnce)) {
                    f |= kFlagOnce;
                }
            } else if (match(TokenKind::KwOwn)) {
                f |= kFlagOwn;
                expect(TokenKind::KwFn, "after 'own' in function type");
                if (match(TokenKind::KwMut)) {
                    f |= kFlagMut;
                } else if (match(TokenKind::KwOnce)) {
                    f |= kFlagOnce;
                }
            } else {
                expect(TokenKind::KwFn, "in function type");
                if (match(TokenKind::KwMut)) {
                    f |= kFlagMut;
                }
            }
            std::vector<NodeId> pTypes;
            if (expect(TokenKind::LParen, "opening function type parameters")) {
                while (!check(TokenKind::RParen) && !atEof()) {
                    const Span pStart = curSpan();
                    uint32_t pf = 0;
                    if (match(TokenKind::KwIn)) {
                        pf |= kFlagIn;
                    } else if (match(TokenKind::KwInout)) {
                        pf |= kFlagInout;
                    } else if (match(TokenKind::KwMove)) {
                        pf |= kFlagMove;
                    }
                    const NodeId pt = parseType(false);
                    pTypes.push_back(m_ast.add(NodeKind::Param, mergeSpans(pStart, prevSpan()), kInvalidSym, pf, pt));
                    if (!match(TokenKind::Comma)) {
                        break;
                    }
                }
                expect(TokenKind::RParen, "closing function type parameters");
            }
            NodeId rTy = kInvalidNode;
            if (match(TokenKind::Arrow)) {
                rTy = parseType(true);
            }
            // Per SPEC §1: unparenthesized fn_type in ret_type may not have needs/fails.
            if (!inRetType) {
                parseNeedsClause(pTypes);
                parseFailsClause(pTypes);
            }
            const NodeList list = m_ast.addList(pTypes);
            return m_ast.add(NodeKind::TypeFn, mergeSpans(start, prevSpan()), kInvalidSym, f, list.start, list.count,
                             rTy);
        }

        return parseTypePath();
    }

    NodeId parseTypePath()
    {
        Span sp{};
        const SymId sym = parseQualifiedPath(sp);
        std::vector<NodeId> args;
        if (match(TokenKind::LBracket)) {
            while (!check(TokenKind::RBracket) && !atEof()) {
                args.push_back(parseTypeArg());
                if (!match(TokenKind::Comma)) {
                    break;
                }
            }
            expect(TokenKind::RBracket, "closing generic type arguments");
        }
        const NodeList list = m_ast.addList(args);
        return m_ast.add(NodeKind::TypePath, mergeSpans(sp, prevSpan()), sym, 0, list.start, list.count);
    }

    // type_arg = LITERAL | "true" | "false" | "{" expr "}" | type ;
    NodeId parseTypeArg()
    {
        if (check(TokenKind::IntLit) || check(TokenKind::FloatLit) || check(TokenKind::StringLit)
            || check(TokenKind::ByteLit) || check(TokenKind::KwTrue) || check(TokenKind::KwFalse)) {
            const TokIdx tok = advance();
            return m_ast.add(NodeKind::LiteralExpr, m_tokens.spanOf(tok), m_tokens.syms[tok]);
        }
        if (match(TokenKind::LBrace)) {
            const NodeId e = parseExpr(false);
            expect(TokenKind::RBrace, "closing const generic expression");
            return e;
        }
        return parseType(false);
    }

    NodeId parseBlock()
    {
        const Span start = curSpan();
        expect(TokenKind::LBrace, "opening block");
        std::vector<NodeId> stmts;
        while (!check(TokenKind::RBrace) && !atEof()) {
            const TokIdx before = m_pos;
            stmts.push_back(parseStmt());
            if (m_pos == before && !check(TokenKind::RBrace) && !atEof()) {
                advance();
            }
        }
        expect(TokenKind::RBrace, "closing block");
        const NodeList list = m_ast.addList(stmts);
        return m_ast.add(NodeKind::Block, mergeSpans(start, prevSpan()), kInvalidSym, 0, list.start, list.count);
    }

    NodeId parseStmt()
    {
        const Span start = curSpan();

        // Prior-aware checks for common statement mistakes.
        if (checkIdentText("while")) {
            emitPrior("E_PRIOR_WHILE_LOOP", curSpan(), "Stria has no 'while' keyword",
                      "use `loop { if !cond { break } ... }` or `for x in 0..n`",
                      "replace 'while' with 'loop { if !cond { break } ... }'");
            advance();
            (void)parseExpr(false);
            if (check(TokenKind::LBrace)) {
                (void)parseBlock();
            }
            return m_ast.add(NodeKind::ErrorNode, mergeSpans(start, prevSpan()));
        }
        if (checkIdentText("unsafe") && checkNext(TokenKind::LBrace)) {
            emitPrior("E_PRIOR_UNSAFE", curSpan(), "Stria has no 'unsafe' blocks",
                      "isolate raw C/C++ operations inside manifest-authorized `ffi_modules` using "
                      "`trust(\"rationale\") { ... }`",
                      "replace 'unsafe' with 'trust(\"...\")' inside an authorized ffi_module");
            advance();
            (void)parseBlock();
            return m_ast.add(NodeKind::ErrorNode, mergeSpans(start, prevSpan()));
        }

        switch (peek()) {
        case TokenKind::KwLet: {
            advance();
            const NodeId pat = parsePattern();
            NodeId ty = kInvalidNode;
            if (match(TokenKind::Colon)) {
                ty = parseType(false);
            }
            expect(TokenKind::Eq, "in 'let' statement");
            const NodeId init = parseExpr(false);
            return m_ast.add(NodeKind::LetStmt, mergeSpans(start, prevSpan()), kInvalidSym, 0, pat, ty, init);
        }
        case TokenKind::KwVar: {
            advance();
            const SymId name = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
            if (name == kInvalidSym) {
                errorHere("E_PARSE_EXPECTED_IDENT", "expected variable name after 'var'");
            }
            NodeId ty = kInvalidNode;
            if (match(TokenKind::Colon)) {
                ty = parseType(false);
            }
            expect(TokenKind::Eq, "in 'var' statement");
            const NodeId init = parseExpr(false);
            return m_ast.add(NodeKind::VarStmt, mergeSpans(start, prevSpan()), name, 0, ty, init);
        }
        case TokenKind::KwDefer:
        case TokenKind::KwErrDefer: {
            const bool isErr = check(TokenKind::KwErrDefer);
            advance();
            const NodeId e = parseExpr(false);
            return m_ast.add(isErr ? NodeKind::ErrDeferStmt : NodeKind::DeferStmt, mergeSpans(start, prevSpan()),
                             kInvalidSym, 0, e);
        }
        case TokenKind::KwWith: {
            advance();
            std::vector<NodeId> binds;
            do {
                Span sp{};
                const SymId cap = parseQualifiedPath(sp);
                expect(TokenKind::Eq, "in 'with' capability binding");
                uint32_t bf = 0;
                if (match(TokenKind::KwInout)) {
                    bf |= kFlagInout;
                }
                const NodeId val = parseExpr(false);
                binds.push_back(m_ast.add(NodeKind::CapBind, mergeSpans(sp, prevSpan()), cap, bf, val));
            } while (match(TokenKind::Comma));
            const NodeId body = parseBlock();
            const NodeList list = m_ast.addList(binds);
            return m_ast.add(NodeKind::WithStmt, mergeSpans(start, prevSpan()), kInvalidSym, 0, list.start, list.count,
                             body);
        }
        case TokenKind::KwScope: {
            advance();
            expect(TokenKind::Pipe, "after 'scope'");
            const SymId handle = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
            expect(TokenKind::Pipe, "closing scope handle");
            const NodeId body = parseBlock();
            return m_ast.add(NodeKind::ScopeStmt, mergeSpans(start, prevSpan()), handle, 0, body);
        }
        case TokenKind::KwWeakSection: {
            advance();
            expect(TokenKind::LParen, "after 'weak_section'");
            const NodeId lockExpr = parseExpr(false);
            expect(TokenKind::RParen, "closing weak_section lock");
            const NodeId fastBlock = parseBlock();
            expect(TokenKind::KwUpgrade, "after weak_section fast block");
            expect(TokenKind::Pipe, "after 'upgrade'");
            expect(TokenKind::KwInout, "before upgrade binding");
            const SymId dataName = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
            expect(TokenKind::Pipe, "closing upgrade binding");
            const NodeId upgBlock = parseBlock();
            return m_ast.add(NodeKind::WeakStmt, mergeSpans(start, prevSpan()), dataName, 0, lockExpr, fastBlock,
                             upgBlock);
        }
        case TokenKind::KwIndependent:
        case TokenKind::KwFor: {
            uint32_t ff = 0;
            if (match(TokenKind::KwIndependent)) {
                ff |= kFlagIndependent;
            }
            expect(TokenKind::KwFor, "at for loop");
            if (match(TokenKind::KwInout)) {
                ff |= kFlagInout;
            }
            const NodeId pat = parsePattern();
            expect(TokenKind::KwIn, "in for loop");
            const NodeId iter = parseExpr(false);
            const NodeId body = parseBlock();
            return m_ast.add(NodeKind::ForStmt, mergeSpans(start, prevSpan()), kInvalidSym, ff, pat, iter, body);
        }
        case TokenKind::KwReturn: {
            advance();
            NodeId val = kInvalidNode;
            if (!atEof() && !check(TokenKind::RBrace) && !m_tokens.precededByNewline(m_pos)) {
                val = parseExpr(false);
            }
            return m_ast.add(NodeKind::ReturnStmt, mergeSpans(start, prevSpan()), kInvalidSym, 0, val);
        }
        case TokenKind::KwBreak: {
            advance();
            SymId label = kInvalidSym;
            if (match(TokenKind::At) && check(TokenKind::Ident)) {
                label = m_tokens.syms[advance()];
            }
            NodeId val = kInvalidNode;
            if (!atEof() && !check(TokenKind::RBrace) && !m_tokens.precededByNewline(m_pos)) {
                val = parseExpr(false);
            }
            return m_ast.add(NodeKind::BreakStmt, mergeSpans(start, prevSpan()), label, 0, val);
        }
        case TokenKind::KwContinue: {
            advance();
            SymId label = kInvalidSym;
            if (match(TokenKind::At) && check(TokenKind::Ident)) {
                label = m_tokens.syms[advance()];
            }
            return m_ast.add(NodeKind::ContinueStmt, mergeSpans(start, prevSpan()), label);
        }
        default: {
            const NodeId lhs = parseExpr(false);
            if (match(TokenKind::Eq)) {
                const NodeId rhs = parseExpr(false);
                return m_ast.add(NodeKind::AssignStmt, mergeSpans(start, prevSpan()), kInvalidSym, 0, lhs, rhs);
            }
            return m_ast.add(NodeKind::ExprStmt, mergeSpans(start, prevSpan()), kInvalidSym, 0, lhs);
        }
        }
    }

    NodeId parseExpr(bool disallowLeadingBlock)
    {
        if (check(TokenKind::KwFail)) {
            const Span start = curSpan();
            advance();
            NodeId val = kInvalidNode;
            if (!atEof() && !check(TokenKind::RBrace) && !m_tokens.precededByNewline(m_pos)) {
                val = parseExpr(false);
            } else {
                errorHere("E_PARSE_EXPECTED_EXPR", "expected error value after 'fail'");
            }
            return m_ast.add(NodeKind::FailExpr, mergeSpans(start, prevSpan()), kInvalidSym, 0, val);
        }
        if (check(TokenKind::Pipe) || (check(TokenKind::KwPar) && checkNext(TokenKind::Pipe))
            || (check(TokenKind::KwOwn) && checkNext(TokenKind::Pipe))) {
            return parseLambda();
        }
        return parseCatchExpr(disallowLeadingBlock);
    }

    NodeId parseLambda()
    {
        const Span start = curSpan();
        uint32_t lf = 0;
        if (match(TokenKind::KwPar)) {
            lf |= kFlagPar;
        } else if (match(TokenKind::KwOwn)) {
            lf |= kFlagOwn;
        }
        expect(TokenKind::Pipe, "starting lambda parameter list");
        std::vector<NodeId> lparams;
        while (!check(TokenKind::Pipe) && !atEof()) {
            const Span pStart = curSpan();
            if (match(TokenKind::Underscore)) {
                lparams.push_back(m_ast.add(NodeKind::Param, pStart, m_strings.intern("_")));
            } else {
                uint32_t pf = 0;
                if (match(TokenKind::KwIn)) {
                    pf |= kFlagIn;
                } else if (match(TokenKind::KwInout)) {
                    pf |= kFlagInout;
                } else if (match(TokenKind::KwMove)) {
                    pf |= kFlagMove;
                }
                const SymId pName = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
                if (pName == kInvalidSym) {
                    errorHere("E_PARSE_EXPECTED_IDENT", "expected lambda parameter name");
                    break;
                }
                NodeId pTy = kInvalidNode;
                if (match(TokenKind::Colon)) {
                    pTy = parseType(false);
                }
                lparams.push_back(m_ast.add(NodeKind::Param, mergeSpans(pStart, prevSpan()), pName, pf, pTy));
            }
            if (!match(TokenKind::Comma)) {
                break;
            }
        }
        expect(TokenKind::Pipe, "closing lambda parameter list");

        NodeId retTy = kInvalidNode;
        std::vector<NodeId> clauses;
        bool mustBeBlock = false;
        if (match(TokenKind::Arrow)) {
            retTy = parseType(true);
            parseNeedsClause(clauses);
            parseFailsClause(clauses);
            mustBeBlock = true;
        } else if (check(TokenKind::KwNeeds)) {
            parseNeedsClause(clauses);
            parseFailsClause(clauses);
            mustBeBlock = true;
        } else if (check(TokenKind::KwFails)) {
            parseFailsClause(clauses);
            mustBeBlock = true;
        }
        (void)clauses;

        const NodeId body = mustBeBlock ? parseBlock() : parseExpr(false);
        const NodeList list = m_ast.addList(lparams);
        return m_ast.add(NodeKind::LambdaExpr, mergeSpans(start, prevSpan()), kInvalidSym, lf, list.start, list.count,
                         retTy, body);
    }

    NodeId parseCatchExpr(bool disallowLeadingBlock)
    {
        NodeId lhs = parseCoalesceExpr(disallowLeadingBlock);
        if (match(TokenKind::KwCatch)) {
            const Span start = m_ast.spans[lhs];
            expect(TokenKind::Pipe, "after 'catch'");
            SymId errSym = kInvalidSym;
            if (check(TokenKind::Ident) || check(TokenKind::Underscore)) {
                errSym = (peek() == TokenKind::Underscore) ? m_strings.intern("_") : m_tokens.syms[m_pos];
                advance();
            } else {
                errorHere("E_PARSE_EXPECTED_IDENT", "expected error binding after 'catch |'");
            }
            if (match(TokenKind::Comma)) {
                if (check(TokenKind::Ident) || check(TokenKind::Underscore)) {
                    advance();
                } else {
                    errorHere("E_PARSE_EXPECTED_IDENT", "expected trace binding after ',' in 'catch'");
                }
            }
            expect(TokenKind::Pipe, "closing 'catch' bindings");
            const NodeId handler = parseExpr(false);
            return m_ast.add(NodeKind::CatchExpr, mergeSpans(start, prevSpan()), errSym, 0, lhs, handler);
        }
        return lhs;
    }

    NodeId parseCoalesceExpr(bool disallowLeadingBlock)
    {
        NodeId lhs = parseBinExpr(1, PrecFamily::None, disallowLeadingBlock);
        while (match(TokenKind::QuestionQuestion)) {
            const NodeId rhs = parseBinExpr(1, PrecFamily::None, false);
            lhs = m_ast.add(NodeKind::CoalesceExpr, mergeSpans(m_ast.spans[lhs], m_ast.spans[rhs]), kInvalidSym, 0, lhs,
                            rhs);
        }
        return lhs;
    }

    NodeId parseBinExpr(uint8_t minPrec, PrecFamily parentFamily, bool disallowLeadingBlock)
    {
        NodeId lhs = parseUnaryExpr(disallowLeadingBlock);
        PrecFamily curFamily = PrecFamily::None;

        while (true) {
            const TokenKind op = peek();
            const BinOpInfo info = binOpInfo(op);
            if (info.prec == 0 || info.prec < minPrec) {
                break;
            }
            // Check flat precedence family rules!
            if (familiesConflict(parentFamily, info.family) || familiesConflict(curFamily, info.family)) {
                errorHere("E_PRECEDENCE_MIX",
                          std::string("cannot mix ") + tokenKindName(op)
                              + " with surrounding operator family without explicit parentheses",
                          "add parentheses `( ... )` to make precedence explicit");
            }
            const Span opSpan = curSpan();
            advance();
            const uint8_t nextMin = info.prec + 1;
            const NodeId rhs = parseBinExpr(nextMin, info.family, false);
            const NodeKind nk = (info.family == PrecFamily::Range) ? NodeKind::RangeExpr : NodeKind::BinaryExpr;
            const uint32_t f = (op == TokenKind::DotDotEq) ? kFlagInclusive : 0;
            lhs = m_ast.add(nk, mergeSpans(m_ast.spans[lhs], m_ast.spans[rhs]), m_strings.intern(tokenKindName(op)), f,
                            lhs, rhs, static_cast<uint32_t>(op), opSpan.offset);
            curFamily = info.family;
        }
        return lhs;
    }

    NodeId parseUnaryExpr(bool disallowLeadingBlock)
    {
        const Span start = curSpan();
        // Prior-aware check for `&mut x` in expression position.
        if (check(TokenKind::Amp) && checkNext(TokenKind::KwMut)) {
            const Span sp = mergeSpans(curSpan(), m_tokens.spanOf(m_pos + 1));
            emitPrior("E_PRIOR_RUST_AMP_MUT", sp, "Stria has no '&mut' operator",
                      "use `inout x` to pass an exclusive mutable borrow", "replace '&mut' with 'inout'", "inout");
            advance();
            advance();
            return parsePostfix(false);
        }
        if (check(TokenKind::Minus) || check(TokenKind::Bang) || check(TokenKind::Tilde)) {
            const TokenKind op = peek();
            advance();
            const NodeId operand = parseUnaryExpr(false);
            return m_ast.add(NodeKind::UnaryExpr, mergeSpans(start, m_ast.spans[operand]),
                             m_strings.intern(tokenKindName(op)), 0, operand, static_cast<uint32_t>(op));
        }
        if (match(TokenKind::KwMove)) {
            const NodeId operand = parsePostfix(false);
            return m_ast.add(NodeKind::MoveExpr, mergeSpans(start, m_ast.spans[operand]), kInvalidSym, 0, operand);
        }
        return parsePostfix(disallowLeadingBlock);
    }

    NodeId parsePostfix(bool disallowLeadingBlock)
    {
        NodeId expr = parsePrimary(disallowLeadingBlock);

        while (true) {
            // Newline rule: `(` or `[` on a new line starts a new statement, never continues postfix.
            if (m_tokens.precededByNewline(m_pos) && (check(TokenKind::LParen) || check(TokenKind::LBracket))) {
                break;
            }
            if (check(TokenKind::Dot)) {
                if (checkNext(TokenKind::Ident)) {
                    advance();
                    const SymId field = m_tokens.syms[advance()];
                    expr = m_ast.add(NodeKind::FieldExpr, mergeSpans(m_ast.spans[expr], prevSpan()), field, 0, expr);
                    continue;
                }
                if (checkNext(TokenKind::IntLit)) {
                    advance();
                    const SymId idx = m_tokens.syms[advance()];
                    expr = m_ast.add(NodeKind::TupleIndexExpr, mergeSpans(m_ast.spans[expr], prevSpan()), idx, 0, expr);
                    continue;
                }
                if (checkNext(TokenKind::LBracket)) {
                    advance();
                    advance();
                    std::vector<NodeId> targs;
                    while (!check(TokenKind::RBracket) && !atEof()) {
                        targs.push_back(parseTypeArg());
                        if (!match(TokenKind::Comma)) {
                            break;
                        }
                    }
                    expect(TokenKind::RBracket, "closing generic arguments");
                    const NodeList list = m_ast.addList(targs);
                    expr = m_ast.add(NodeKind::GenericApplyExpr, mergeSpans(m_ast.spans[expr], prevSpan()), kInvalidSym,
                                     0, list.start, list.count, expr);
                    continue;
                }
                if (checkNext(TokenKind::LBrace)) {
                    advance();
                    advance();
                    uint32_t sf = 0;
                    std::vector<NodeId> inits;
                    if (check(TokenKind::DotDot) && checkNext(TokenKind::KwZeroed)) {
                        advance();
                        advance();
                        sf |= kFlagZeroed;
                    } else {
                        while (!check(TokenKind::RBrace) && !atEof()) {
                            if (check(TokenKind::DotDot) && checkNext(TokenKind::KwZeroed)) {
                                advance();
                                advance();
                                sf |= kFlagZeroed;
                                break;
                            }
                            const Span fStart = curSpan();
                            const SymId fName = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
                            if (fName == kInvalidSym) {
                                errorHere("E_PARSE_EXPECTED_IDENT", "expected field name in struct literal");
                                break;
                            }
                            expect(TokenKind::Colon, "after field name in struct literal");
                            const NodeId val = parseExpr(false);
                            inits.push_back(
                                m_ast.add(NodeKind::FieldInit, mergeSpans(fStart, prevSpan()), fName, 0, val));
                            if (!match(TokenKind::Comma)) {
                                break;
                            }
                        }
                    }
                    expect(TokenKind::RBrace, "closing struct literal");
                    const NodeList list = m_ast.addList(inits);
                    expr = m_ast.add(NodeKind::StructLitExpr, mergeSpans(m_ast.spans[expr], prevSpan()), kInvalidSym,
                                     sf, list.start, list.count, expr);
                    continue;
                }
                break;
            }
            if (match(TokenKind::LBracket)) {
                const NodeId idx = parseExpr(false);
                expect(TokenKind::RBracket, "closing index expression");
                expr = m_ast.add(NodeKind::IndexExpr, mergeSpans(m_ast.spans[expr], prevSpan()), kInvalidSym, 0, expr,
                                 idx);
                continue;
            }
            if (match(TokenKind::LParen)) {
                std::vector<NodeId> args;
                while (!check(TokenKind::RParen) && !atEof()) {
                    const Span aStart = curSpan();
                    uint32_t af = 0;
                    if (match(TokenKind::KwIn)) {
                        af |= kFlagIn;
                    } else if (match(TokenKind::KwInout)) {
                        af |= kFlagInout;
                    }
                    const NodeId val = parseExpr(false);
                    args.push_back(m_ast.add(NodeKind::CallArg, mergeSpans(aStart, prevSpan()), kInvalidSym, af, val));
                    if (!match(TokenKind::Comma)) {
                        break;
                    }
                }
                expect(TokenKind::RParen, "closing call arguments");
                const NodeList list = m_ast.addList(args);
                expr = m_ast.add(NodeKind::CallExpr, mergeSpans(m_ast.spans[expr], prevSpan()), kInvalidSym, 0,
                                 list.start, list.count, expr);
                continue;
            }
            if (match(TokenKind::Question)) {
                expr = m_ast.add(NodeKind::TryExpr, mergeSpans(m_ast.spans[expr], prevSpan()), kInvalidSym, 0, expr);
                continue;
            }
            break;
        }

        return expr;
    }

    NodeId parsePrimary(bool disallowLeadingBlock)
    {
        const Span start = curSpan();
        switch (peek()) {
        case TokenKind::IntLit:
        case TokenKind::FloatLit:
        case TokenKind::StringLit:
        case TokenKind::ByteLit:
        case TokenKind::KwTrue:
        case TokenKind::KwFalse: {
            const TokIdx tok = advance();
            SymId s = m_tokens.syms[tok];
            if (s == kInvalidSym) {
                s = m_strings.intern(m_sources.slice(m_tokens.spanOf(tok)));
            }
            return m_ast.add(NodeKind::LiteralExpr, m_tokens.spanOf(tok), s);
        }
        case TokenKind::Ident: {
            const TokIdx tok = advance();
            return m_ast.add(NodeKind::IdentExpr, m_tokens.spanOf(tok), m_tokens.syms[tok]);
        }
        case TokenKind::Dot: {
            advance();
            const SymId v = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
            if (v == kInvalidSym) {
                errorHere("E_PARSE_EXPECTED_IDENT", "expected enum variant identifier after '.'");
            }
            return m_ast.add(NodeKind::DotVariantExpr, mergeSpans(start, prevSpan()), v);
        }
        case TokenKind::LBrace:
            if (disallowLeadingBlock) {
                errorHere("E_PARSE_UNEXPECTED_BLOCK", "block not allowed here");
                return m_ast.add(NodeKind::ErrorNode, start);
            }
            return parseBlock();
        case TokenKind::KwIf:
            return parseIfExpr();
        case TokenKind::KwMatch:
            return parseMatchExpr();
        case TokenKind::KwLoop: {
            advance();
            SymId label = kInvalidSym;
            if (match(TokenKind::At) && check(TokenKind::Ident)) {
                label = m_tokens.syms[advance()];
            }
            const NodeId body = parseBlock();
            return m_ast.add(NodeKind::LoopExpr, mergeSpans(start, prevSpan()), label, 0, body);
        }
        case TokenKind::KwTrust: {
            advance();
            expect(TokenKind::LParen, "after 'trust'");
            const SymId reason = check(TokenKind::StringLit) ? m_tokens.syms[advance()] : kInvalidSym;
            if (reason == kInvalidSym) {
                errorHere("E_PARSE_EXPECTED_STRING", "expected rationale string literal in 'trust(...)'");
            }
            expect(TokenKind::RParen, "closing 'trust(...)'");
            const NodeId body = parseBlock();
            return m_ast.add(NodeKind::TrustExpr, mergeSpans(start, prevSpan()), reason, 0, body);
        }
        case TokenKind::LParen: {
            advance();
            std::vector<NodeId> elems;
            while (!check(TokenKind::RParen) && !atEof()) {
                elems.push_back(parseExpr(false));
                if (!match(TokenKind::Comma)) {
                    break;
                }
            }
            expect(TokenKind::RParen, "closing parenthesized/tuple expression");
            const NodeList list = m_ast.addList(elems);
            return m_ast.add(NodeKind::TupleExpr, mergeSpans(start, prevSpan()), kInvalidSym, 0, list.start,
                             list.count);
        }
        case TokenKind::LBracket: {
            advance();
            std::vector<NodeId> elems;
            while (!check(TokenKind::RBracket) && !atEof()) {
                elems.push_back(parseExpr(false));
                if (!match(TokenKind::Comma)) {
                    break;
                }
            }
            expect(TokenKind::RBracket, "closing array literal");
            const NodeList list = m_ast.addList(elems);
            return m_ast.add(NodeKind::ArrayExpr, mergeSpans(start, prevSpan()), kInvalidSym, 0, list.start,
                             list.count);
        }
        default:
            errorHere("E_PARSE_EXPECTED_EXPR", std::string("expected expression, found ") + tokenKindName(peek()));
            return m_ast.add(NodeKind::ErrorNode, start);
        }
    }

    NodeId parseIfExpr()
    {
        const Span start = curSpan();
        expect(TokenKind::KwIf, "at 'if'");
        const NodeId cond = parseExpr(false);
        const NodeId thenBlk = parseBlock();
        NodeId elseBranch = kInvalidNode;
        if (match(TokenKind::KwElse)) {
            if (check(TokenKind::KwIf)) {
                elseBranch = parseIfExpr();
            } else {
                elseBranch = parseBlock();
            }
        }
        return m_ast.add(NodeKind::IfExpr, mergeSpans(start, prevSpan()), kInvalidSym, 0, cond, thenBlk, elseBranch);
    }

    NodeId parseMatchExpr()
    {
        const Span start = curSpan();
        expect(TokenKind::KwMatch, "at 'match'");
        const NodeId scrut = parseExpr(false);
        std::vector<NodeId> arms;
        if (expect(TokenKind::LBrace, "opening match body")) {
            while (!check(TokenKind::RBrace) && !atEof()) {
                const Span aStart = curSpan();
                const NodeId pat = parsePattern();
                NodeId guard = kInvalidNode;
                if (match(TokenKind::KwIf)) {
                    guard = parseExpr(false);
                }
                expect(TokenKind::FatArrow, "in match arm");
                NodeId body = kInvalidNode;
                if (check(TokenKind::LBrace)) {
                    body = parseBlock();
                    match(TokenKind::Comma);
                } else {
                    body = parseExpr(true); // expr_no_block
                    if (!check(TokenKind::RBrace)) {
                        expect(TokenKind::Comma, "after non-block match arm");
                    }
                }
                arms.push_back(
                    m_ast.add(NodeKind::MatchArm, mergeSpans(aStart, prevSpan()), kInvalidSym, 0, pat, guard, body));
            }
            expect(TokenKind::RBrace, "closing match body");
        }
        const NodeList list = m_ast.addList(arms);
        return m_ast.add(NodeKind::MatchExpr, mergeSpans(start, prevSpan()), kInvalidSym, 0, list.start, list.count,
                         scrut);
    }

    NodeId parsePattern()
    {
        const Span start = curSpan();
        if (match(TokenKind::Underscore)) {
            return m_ast.add(NodeKind::PatternWild, start);
        }
        if (check(TokenKind::Minus) && (checkNext(TokenKind::IntLit) || checkNext(TokenKind::FloatLit))) {
            advance();
            const TokIdx lit = advance();
            return m_ast.add(NodeKind::PatternLit, mergeSpans(start, m_tokens.spanOf(lit)), m_tokens.syms[lit]);
        }
        if (check(TokenKind::IntLit) || check(TokenKind::FloatLit) || check(TokenKind::StringLit)
            || check(TokenKind::ByteLit) || check(TokenKind::KwTrue) || check(TokenKind::KwFalse)) {
            const TokIdx lit = advance();
            return m_ast.add(NodeKind::PatternLit, m_tokens.spanOf(lit), m_tokens.syms[lit]);
        }
        if (match(TokenKind::Dot)) {
            const SymId v = check(TokenKind::Ident) ? m_tokens.syms[advance()] : kInvalidSym;
            std::vector<NodeId> subs;
            if (match(TokenKind::LParen)) {
                while (!check(TokenKind::RParen) && !atEof()) {
                    subs.push_back(parsePattern());
                    if (!match(TokenKind::Comma)) {
                        break;
                    }
                }
                expect(TokenKind::RParen, "closing variant pattern");
            }
            const NodeList list = m_ast.addList(subs);
            return m_ast.add(NodeKind::PatternDotVariant, mergeSpans(start, prevSpan()), v, 0, list.start, list.count);
        }
        if (match(TokenKind::LParen)) {
            std::vector<NodeId> subs;
            while (!check(TokenKind::RParen) && !atEof()) {
                subs.push_back(parsePattern());
                if (!match(TokenKind::Comma)) {
                    break;
                }
            }
            expect(TokenKind::RParen, "closing tuple pattern");
            const NodeList list = m_ast.addList(subs);
            return m_ast.add(NodeKind::PatternTuple, mergeSpans(start, prevSpan()), kInvalidSym, 0, list.start,
                             list.count);
        }
        if (check(TokenKind::Ident)) {
            Span sp{};
            const SymId p = parseQualifiedPath(sp);
            std::vector<NodeId> subs;
            if (match(TokenKind::LParen)) {
                while (!check(TokenKind::RParen) && !atEof()) {
                    subs.push_back(parsePattern());
                    if (!match(TokenKind::Comma)) {
                        break;
                    }
                }
                expect(TokenKind::RParen, "closing path pattern");
            }
            const NodeList list = m_ast.addList(subs);
            return m_ast.add(NodeKind::PatternPath, mergeSpans(sp, prevSpan()), p, 0, list.start, list.count);
        }
        errorHere("E_PARSE_EXPECTED_PATTERN", std::string("expected pattern, found ") + tokenKindName(peek()));
        return m_ast.add(NodeKind::ErrorNode, start);
    }
};

} // namespace

NodeId parseFile(const TokenPool& tokens, const SourceManager& sources, StringPool& strings, AstPool& ast,
                 DiagSink& diags)
{
    Parser parser(tokens, sources, strings, ast, diags);
    return parser.parseRoot();
}

} // namespace Stria
