// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Source.h"

#include <cstdint>
#include <string>
#include <vector>

namespace Stria {

enum class Severity : uint8_t {
    Error,
    Warning,
    Note,
};

struct TextEdit
{
    Span span{};
    std::string replacement;
};

struct Fix
{
    std::string description;
    std::string confidence = "structural_hint"; // "machine_applicable" | "structural_hint"
    std::vector<TextEdit> edits;
};

struct Diagnostic
{
    std::string code;
    Severity severity = Severity::Error;
    Span span{};
    std::string message;
    std::string hint;
    std::vector<Fix> fixes;
};

class DiagSink
{
public:
    void emit(Diagnostic diag);
    void error(std::string code, Span span, std::string message, std::string hint = {});

    bool hasErrors() const;
    const std::vector<Diagnostic>& diagnostics() const;
    void clear();

    std::string renderHuman(const SourceManager& sources) const;
    std::string renderJson(const SourceManager& sources, double elapsedMs) const;

private:
    std::vector<Diagnostic> m_diags;
    uint32_t m_errorCount = 0;
};

} // namespace Stria
