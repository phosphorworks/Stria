// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Formatter.h"

#include "Diag.h"
#include "Lexer.h"
#include "Source.h"

#include <algorithm>
#include <set>
#include <system_error>

namespace Stria {

namespace FormatterDetail {

bool isOpenDelim(TokenKind kind)
{
    return kind == TokenKind::LBrace || kind == TokenKind::LParen || kind == TokenKind::LBracket;
}

bool isCloseDelim(TokenKind kind)
{
    return kind == TokenKind::RBrace || kind == TokenKind::RParen || kind == TokenKind::RBracket;
}

std::string normalizeLineEndings(std::string_view input)
{
    std::string out;
    out.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '\r' && i + 1 < input.size() && input[i + 1] == '\n') {
            out.push_back('\n');
            ++i;
        } else {
            out.push_back(input[i]);
        }
    }
    return out;
}

std::string_view trimLineSpaces(std::string_view line)
{
    while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) {
        line.remove_prefix(1);
    }
    while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) {
        line.remove_suffix(1);
    }
    return line;
}

bool shouldSkipDirName(std::string_view name)
{
    if (name.empty()) {
        return false;
    }
    if (name.front() == '.') {
        return true;
    }
    return name == "build" || name.starts_with("build-");
}

} // namespace FormatterDetail

bool formatStriaSource(std::string_view input, std::string& outFormatted, std::string& errOut)
{
    outFormatted.clear();
    errOut.clear();

    const std::string normalized = FormatterDetail::normalizeLineEndings(input);

    SourceManager sources;
    StringPool strings;
    DiagSink diags;
    const FileId fid = sources.addFile("<format>", normalized);
    const TokenPool tokens = lexFile(fid, sources, strings, diags);
    if (diags.hasErrors()) {
        errOut = diags.renderHuman(sources);
        return false;
    }

    struct LineRange
    {
        uint32_t start = 0;
        uint32_t end = 0;
    };

    std::vector<LineRange> lines;
    {
        uint32_t lineStart = 0;
        const auto len = static_cast<uint32_t>(normalized.size());
        for (uint32_t i = 0; i < len; ++i) {
            if (normalized[i] == '\n') {
                lines.push_back(LineRange{lineStart, i});
                lineStart = i + 1U;
            }
        }
        if (lineStart < len) {
            lines.push_back(LineRange{lineStart, len});
        }
    }

    if (lines.empty()) {
        return true;
    }

    // Group token kinds by line index using token byte offsets.
    std::vector<std::vector<TokenKind>> lineTokens(lines.size());
    size_t curLine = 0;
    for (TokIdx idx = 1; idx < tokens.count(); ++idx) {
        const TokenKind kind = tokens.kinds[idx];
        if (kind == TokenKind::Eof) {
            break;
        }
        const uint32_t off = tokens.offsets[idx];
        while (curLine + 1 < lines.size() && off > lines[curLine].end) {
            ++curLine;
        }
        if (curLine < lines.size()) {
            lineTokens[curLine].push_back(kind);
        }
    }

    outFormatted.reserve(normalized.size() + 16U);
    int depth = 0;
    bool emittedAny = false;
    int pendingBlankLines = 0;

    for (size_t li = 0; li < lines.size(); ++li) {
        const std::string_view rawLine(normalized.data() + lines[li].start, lines[li].end - lines[li].start);
        const std::string_view trimmed = FormatterDetail::trimLineSpaces(rawLine);

        if (trimmed.empty()) {
            if (emittedAny) {
                ++pendingBlankLines;
            }
            continue;
        }

        if (pendingBlankLines > 0) {
            outFormatted.push_back('\n');
            pendingBlankLines = 0;
        }

        const auto& toks = lineTokens[li];
        int leadingCloses = 0;
        for (TokenKind kind : toks) {
            if (FormatterDetail::isCloseDelim(kind)) {
                ++leadingCloses;
            } else {
                break;
            }
        }

        const int indentLevel = std::max(0, depth - leadingCloses);
        outFormatted.append(static_cast<size_t>(indentLevel) * 4U, ' ');
        outFormatted.append(trimmed);
        outFormatted.push_back('\n');
        emittedAny = true;

        for (TokenKind kind : toks) {
            if (FormatterDetail::isOpenDelim(kind)) {
                ++depth;
            } else if (FormatterDetail::isCloseDelim(kind)) {
                if (depth > 0) {
                    --depth;
                }
            }
        }
    }

    return true;
}

bool collectStriaFiles(const std::vector<std::string>& inputs, std::vector<std::filesystem::path>& outFiles,
                       std::string& errOut)
{
    outFiles.clear();
    errOut.clear();

    std::set<std::filesystem::path> seen;
    for (const auto& raw : inputs) {
        std::filesystem::path p(raw);
        std::error_code ec;
        if (!std::filesystem::exists(p, ec)) {
            errOut = "path does not exist: '" + raw + "'";
            return false;
        }
        if (std::filesystem::is_regular_file(p, ec)) {
            const auto canon = std::filesystem::weakly_canonical(p, ec);
            const auto key = ec ? p : canon;
            if (seen.insert(key).second) {
                outFiles.push_back(p);
            }
            continue;
        }
        if (std::filesystem::is_directory(p, ec)) {
            std::vector<std::filesystem::path> found;
            auto it = std::filesystem::recursive_directory_iterator(p, ec);
            const auto end = std::filesystem::recursive_directory_iterator();
            if (ec) {
                errOut = "failed to scan directory '" + raw + "': " + ec.message();
                return false;
            }
            for (; it != end; it.increment(ec)) {
                if (ec) {
                    errOut = "failed while scanning directory '" + raw + "': " + ec.message();
                    return false;
                }
                const auto& entry = *it;
                if (entry.is_directory(ec)) {
                    if (FormatterDetail::shouldSkipDirName(entry.path().filename().string())) {
                        it.disable_recursion_pending();
                    }
                    continue;
                }
                if (entry.is_regular_file(ec) && entry.path().extension() == ".stria") {
                    found.push_back(entry.path());
                }
            }
            std::sort(found.begin(), found.end());
            for (const auto& f : found) {
                const auto canon = std::filesystem::weakly_canonical(f, ec);
                const auto key = ec ? f : canon;
                if (seen.insert(key).second) {
                    outFiles.push_back(f);
                }
            }
            continue;
        }
        errOut = "unsupported path type: '" + raw + "'";
        return false;
    }

    return true;
}

} // namespace Stria
