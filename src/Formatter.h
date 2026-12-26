// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace Stria {

// Format a Stria source string into canonical 4-space LF form.
// Preserves comments and string or byte literals, strips trailing whitespace,
// collapses repeated blank lines, and ensures a single trailing newline.
bool formatStriaSource(std::string_view input, std::string& outFormatted, std::string& errOut);

// Collect sorted `.stria` files from file or directory paths.
bool collectStriaFiles(const std::vector<std::string>& inputs, std::vector<std::filesystem::path>& outFiles,
                       std::string& errOut);

} // namespace Stria
