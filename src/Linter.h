// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "TargetInfo.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace Stria {

struct LintEdit
{
    uint32_t offset = 0;
    uint32_t length = 0;
    std::string replacement;
};

struct LintDiagnostic
{
    std::string file;
    uint32_t line = 1;
    uint32_t col = 1;
    std::string code;
    std::string severity = "warning";
    std::string message;
    bool fixable = false;
    bool fixed = false;
    LintEdit edit{};
};

struct LintFileResult
{
    std::vector<LintDiagnostic> diagnostics;
    std::string updatedContent;
    bool contentChanged = false;
    bool hasSyntaxErrors = false;
    uint32_t fixedCount = 0;
};

// Analyze a single Stria source file and optionally compute safe autofixes.
// Files with lex or parse errors report syntax diagnostics and never apply autofixes.
LintFileResult lintStriaSource(std::string_view filePath, std::string_view content, bool applyFixes,
                               TargetInfo target = hostTargetInfo());

// Render lint diagnostics in human-readable format.
std::string renderLintHuman(const std::vector<LintDiagnostic>& diags, bool dryRun);

// Render lint diagnostics as structured JSON.
std::string renderLintJson(const std::vector<LintDiagnostic>& diags, uint32_t fixedCount, bool dryRun, bool ok);

} // namespace Stria
