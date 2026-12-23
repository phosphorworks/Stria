// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Diag.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <iomanip>
#include <locale>
#include <sstream>
#include <string_view>

namespace Stria {

namespace {

const char* severityString(Severity sev)
{
    switch (sev) {
    case Severity::Error:
        return "error";
    case Severity::Warning:
        return "warning";
    case Severity::Note:
        return "note";
    }
    return "error";
}

bool validFile(const SourceManager& sources, FileId id)
{
    return id != kInvalidFile && id <= sources.fileCount();
}

void writeJsonString(std::ostringstream& out, std::string_view text)
{
    out << '"';
    for (unsigned char c : text) {
        switch (c) {
        case '"':
            out << "\\\"";
            break;
        case '\\':
            out << "\\\\";
            break;
        case '\b':
            out << "\\b";
            break;
        case '\f':
            out << "\\f";
            break;
        case '\n':
            out << "\\n";
            break;
        case '\r':
            out << "\\r";
            break;
        case '\t':
            out << "\\t";
            break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                out << buf;
            } else {
                out << static_cast<char>(c);
            }
            break;
        }
    }
    out << '"';
}

} // namespace

void DiagSink::emit(Diagnostic diag)
{
    if (diag.severity == Severity::Error) {
        ++m_errorCount;
    }
    m_diags.push_back(std::move(diag));
}

void DiagSink::error(std::string code, Span span, std::string message, std::string hint)
{
    emit(Diagnostic{std::move(code), Severity::Error, span, std::move(message), std::move(hint), {}});
}

bool DiagSink::hasErrors() const
{
    return m_errorCount > 0;
}

const std::vector<Diagnostic>& DiagSink::diagnostics() const
{
    return m_diags;
}

void DiagSink::clear()
{
    m_diags.clear();
    m_errorCount = 0;
}

std::string DiagSink::renderHuman(const SourceManager& sources) const
{
    std::ostringstream out;
    out.imbue(std::locale::classic());
    for (const auto& d : m_diags) {
        const bool hasFile = validFile(sources, d.span.file);
        const auto lc = hasFile ? sources.lineCol(d.span) : LineCol{1, 1};
        const std::string_view path = hasFile ? std::string_view(sources.file(d.span.file).path) : "<unknown>";
        out << path << ':' << lc.line << ':' << lc.col << ": " << severityString(d.severity) << '[' << d.code
            << "]: " << d.message << '\n';
        if (hasFile) {
            const auto line = sources.lineText(d.span.file, lc.line);
            const uint32_t colZero = (lc.col > 0) ? (lc.col - 1U) : 0U;
            const uint32_t remaining = (colZero < line.size()) ? static_cast<uint32_t>(line.size() - colZero) : 1U;
            const uint32_t rawLen = (d.span.length > 0) ? d.span.length : 1U;
            const uint32_t caretLen = std::max<uint32_t>(1U, std::min(rawLen, remaining));
            out << "  " << line << '\n';
            out << "  " << std::string(colZero, ' ') << std::string(caretLen, '^') << '\n';
        }
        if (!d.hint.empty()) {
            out << "  hint: " << d.hint << '\n';
        }
        for (const auto& f : d.fixes) {
            out << "  fix (" << f.confidence << "): " << f.description << '\n';
        }
    }
    return out.str();
}

std::string DiagSink::renderJson(const SourceManager& sources, double elapsedMs) const
{
    std::ostringstream out;
    out.imbue(std::locale::classic());
    const double safeElapsed = std::isfinite(elapsedMs) ? elapsedMs : 0.0;
    out << "{\"ok\":" << (hasErrors() ? "false" : "true");
    out << ",\"elapsed_ms\":" << std::fixed << std::setprecision(3) << safeElapsed;
    out << ",\"diagnostics\":[";
    for (size_t i = 0; i < m_diags.size(); ++i) {
        if (i > 0) {
            out << ',';
        }
        const auto& d = m_diags[i];
        const bool hasFile = validFile(sources, d.span.file);
        const auto lc = hasFile ? sources.lineCol(d.span) : LineCol{1, 1};
        const std::string_view path = hasFile ? std::string_view(sources.file(d.span.file).path) : "<unknown>";
        const uint64_t byteEnd = static_cast<uint64_t>(d.span.offset) + static_cast<uint64_t>(d.span.length);
        out << "{\"code\":";
        writeJsonString(out, d.code);
        out << ",\"severity\":";
        writeJsonString(out, severityString(d.severity));
        out << ",\"span\":{\"file\":";
        writeJsonString(out, path);
        out << ",\"line\":" << lc.line << ",\"col\":" << lc.col << ",\"byte_start\":" << d.span.offset
            << ",\"byte_end\":" << byteEnd << '}';
        out << ",\"message\":";
        writeJsonString(out, d.message);
        if (!d.hint.empty()) {
            out << ",\"hint\":";
            writeJsonString(out, d.hint);
        }
        out << ",\"fixes\":[";
        for (size_t j = 0; j < d.fixes.size(); ++j) {
            if (j > 0) {
                out << ',';
            }
            const auto& f = d.fixes[j];
            out << "{\"description\":";
            writeJsonString(out, f.description);
            out << ",\"confidence\":";
            writeJsonString(out, f.confidence);
            out << ",\"edits\":[";
            for (size_t k = 0; k < f.edits.size(); ++k) {
                if (k > 0) {
                    out << ',';
                }
                const auto& e = f.edits[k];
                const std::string_view ePath =
                    validFile(sources, e.span.file) ? std::string_view(sources.file(e.span.file).path) : path;
                const uint64_t eByteEnd = static_cast<uint64_t>(e.span.offset) + static_cast<uint64_t>(e.span.length);
                out << "{\"file\":";
                writeJsonString(out, ePath);
                out << ",\"byte_start\":" << e.span.offset << ",\"byte_end\":" << eByteEnd << ",\"replace\":";
                writeJsonString(out, e.replacement);
                out << '}';
            }
            out << "]}";
        }
        out << "]}";
    }
    out << "]}\n";
    return out.str();
}

} // namespace Stria
