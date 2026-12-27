// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Source.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <utility>

namespace Stria {

SourceManager::SourceManager()
{
    // Entry 0 is the invalid sentinel file.
    m_files.push_back(SourceFile{"<invalid>", {}, {0}});
}

FileId SourceManager::addFile(std::string path, std::string content)
{
    if (content.size() >= static_cast<size_t>(std::numeric_limits<uint32_t>::max())) {
        content.resize(static_cast<size_t>(std::numeric_limits<uint32_t>::max()) - 1U);
    }
    SourceFile sf;
    sf.path = std::move(path);
    sf.content = std::move(content);
    const size_t total = sf.content.size();
    sf.lineStarts.reserve((total / 32U) + 2U);
    sf.lineStarts.push_back(0);
    const char* base = sf.content.data();
    const char* p = base;
    const char* end = base + total;
    while (p < end) {
        const void* nl = std::memchr(p, '\n', static_cast<size_t>(end - p));
        if (nl == nullptr) {
            break;
        }
        const auto* nlPtr = static_cast<const char*>(nl);
        sf.lineStarts.push_back(static_cast<uint32_t>((nlPtr - base) + 1));
        p = nlPtr + 1;
    }
    const auto id = static_cast<FileId>(m_files.size());
    m_files.push_back(std::move(sf));
    return id;
}

std::optional<FileId> SourceManager::loadFile(const std::string& path, std::string& errorOut)
{
    std::error_code ec;
    if (std::filesystem::is_directory(path, ec)) {
        errorOut = "path is a directory: " + path;
        return std::nullopt;
    }
    constexpr auto kMaxFileBytes = static_cast<uintmax_t>(std::numeric_limits<uint32_t>::max());
    const auto fileSize = std::filesystem::file_size(path, ec);
    if (!ec && fileSize >= kMaxFileBytes) {
        errorOut = "file exceeds 4 GiB limit: " + path;
        return std::nullopt;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        errorOut = "cannot open file: " + path;
        return std::nullopt;
    }
    if (!ec && fileSize <= static_cast<uintmax_t>(std::numeric_limits<std::streamsize>::max())) {
        std::string content(static_cast<size_t>(fileSize), '\0');
        if (fileSize > 0U) {
            in.read(content.data(), static_cast<std::streamsize>(fileSize));
            if (in.bad()) {
                errorOut = "failed reading file: " + path;
                return std::nullopt;
            }
            content.resize(static_cast<size_t>(in.gcount()));
        }
        // Read any remaining bytes if the file grows after file_size().
        if (in.good()) {
            const auto next = in.peek();
            if (in.bad()) {
                errorOut = "failed reading file: " + path;
                return std::nullopt;
            }
            if (next != std::char_traits<char>::eof()) {
                std::ostringstream tail;
                tail << in.rdbuf();
                if (in.bad()) {
                    errorOut = "failed reading file: " + path;
                    return std::nullopt;
                }
                content += tail.str();
            }
        }
        if (content.size() >= static_cast<size_t>(std::numeric_limits<uint32_t>::max())) {
            errorOut = "file exceeds 4 GiB limit: " + path;
            return std::nullopt;
        }
        return addFile(path, std::move(content));
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    if (in.bad()) {
        errorOut = "failed reading file: " + path;
        return std::nullopt;
    }
    std::string content = ss.str();
    if (content.size() >= static_cast<size_t>(std::numeric_limits<uint32_t>::max())) {
        errorOut = "file exceeds 4 GiB limit: " + path;
        return std::nullopt;
    }
    return addFile(path, std::move(content));
}

const SourceFile& SourceManager::file(FileId id) const
{
    assert(id < m_files.size());
    if (id >= m_files.size()) {
        return m_files[kInvalidFile];
    }
    return m_files[id];
}

uint32_t SourceManager::fileCount() const
{
    return static_cast<uint32_t>(m_files.size() - 1);
}

LineCol SourceManager::lineCol(Span span) const
{
    if (span.file == kInvalidFile || span.file >= m_files.size()) {
        return LineCol{1, 1};
    }
    const auto& starts = m_files[span.file].lineStarts;
    auto it = std::upper_bound(starts.begin(), starts.end(), span.offset);
    if (it != starts.begin()) {
        --it;
    }
    const auto lineIdx = static_cast<uint32_t>(it - starts.begin());
    const uint32_t col = (span.offset - *it) + 1;
    return LineCol{lineIdx + 1, col};
}

std::string_view SourceManager::slice(Span span) const
{
    if (span.file == kInvalidFile || span.file >= m_files.size()) {
        return {};
    }
    const auto& content = m_files[span.file].content;
    if (span.offset >= content.size()) {
        return {};
    }
    const uint32_t avail = static_cast<uint32_t>(content.size()) - span.offset;
    const uint32_t len = std::min(span.length, avail);
    return std::string_view(content.data() + span.offset, len);
}

std::string_view SourceManager::lineText(FileId id, uint32_t line) const
{
    if (id == kInvalidFile || id >= m_files.size() || line == 0) {
        return {};
    }
    const auto& sf = m_files[id];
    const uint32_t idx = line - 1;
    if (idx >= sf.lineStarts.size()) {
        return {};
    }
    const uint32_t start = sf.lineStarts[idx];
    uint32_t end = (idx + 1 < sf.lineStarts.size()) ? sf.lineStarts[idx + 1] : static_cast<uint32_t>(sf.content.size());
    while (end > start && (sf.content[end - 1] == '\n' || sf.content[end - 1] == '\r')) {
        --end;
    }
    return std::string_view(sf.content.data() + start, end - start);
}

} // namespace Stria
