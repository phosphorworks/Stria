// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Stria {

using FileId = uint32_t;
inline constexpr FileId kInvalidFile = 0;

struct Span
{
    FileId file = kInvalidFile;
    uint32_t offset = 0;
    uint32_t length = 0;
};
static_assert(sizeof(Span) == 12, "Span must stay compact with zero padding");

struct LineCol
{
    uint32_t line = 1;
    uint32_t col = 1;
};
static_assert(sizeof(LineCol) == 8, "LineCol must stay compact with zero padding");

struct SourceFile
{
    std::string path;
    std::string content;
    std::vector<uint32_t> lineStarts;
};

class SourceManager
{
public:
    SourceManager();

    FileId addFile(std::string path, std::string content);
    std::optional<FileId> loadFile(const std::string& path, std::string& errorOut);

    const SourceFile& file(FileId id) const;
    uint32_t fileCount() const;
    LineCol lineCol(Span span) const;
    std::string_view slice(Span span) const;
    std::string_view lineText(FileId id, uint32_t line) const;

private:
    std::vector<SourceFile> m_files;
};

} // namespace Stria
