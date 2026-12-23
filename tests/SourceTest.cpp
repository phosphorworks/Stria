// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Source.h"

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

namespace {

using namespace Stria;

class TempDirGuard
{
public:
    explicit TempDirGuard(std::filesystem::path dir)
        : m_dir(std::move(dir))
    {
    }
    ~TempDirGuard()
    {
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }
    TempDirGuard(const TempDirGuard&) = delete;
    TempDirGuard& operator=(const TempDirGuard&) = delete;

    const std::filesystem::path& path() const
    {
        return m_dir;
    }

private:
    std::filesystem::path m_dir;
};

TEST(SourceTest, MapsLineColSliceAndLineText)
{
    SourceManager sm;
    const FileId fid = sm.addFile("a.stria", "line1\nline2\r\nline3");
    EXPECT_EQ(sm.fileCount(), 1U);

    const auto lc1 = sm.lineCol(Span{fid, 0, 5});
    EXPECT_EQ(lc1.line, 1U);
    EXPECT_EQ(lc1.col, 1U);

    const auto lc2 = sm.lineCol(Span{fid, 8, 2});
    EXPECT_EQ(lc2.line, 2U);
    EXPECT_EQ(lc2.col, 3U);

    EXPECT_EQ(sm.slice(Span{fid, 6, 5}), "line2");
    EXPECT_EQ(sm.lineText(fid, 1), "line1");
    EXPECT_EQ(sm.lineText(fid, 2), "line2");
    EXPECT_EQ(sm.lineText(fid, 3), "line3");
    EXPECT_TRUE(sm.lineText(fid, 0).empty());
    EXPECT_TRUE(sm.lineText(fid, 99).empty());
}

TEST(SourceTest, LoadFileRejectsMissingAndDirectory)
{
    SourceManager sm;
    std::string err;
    const std::string tmplStr = (std::filesystem::temp_directory_path() / "stria_source_test_XXXXXX").string();
    std::vector<char> tmpl(tmplStr.begin(), tmplStr.end());
    tmpl.push_back('\0');
    char* created = mkdtemp(tmpl.data());
    ASSERT_NE(created, nullptr);
    const TempDirGuard guard(created);
    const std::filesystem::path& tempDir = guard.path();

    const auto missing = sm.loadFile((tempDir / "does_not_exist.stria").string(), err);
    EXPECT_FALSE(missing.has_value());
    EXPECT_FALSE(err.empty());

    err.clear();
    const auto dirRes = sm.loadFile(tempDir.string(), err);
    EXPECT_FALSE(dirRes.has_value());
    EXPECT_NE(err.find("directory"), std::string::npos);

    const auto filePath = tempDir / "sample.stria";
    {
        std::ofstream out(filePath, std::ios::binary);
        out << "module sample\n";
        ASSERT_TRUE(out.good());
    }
    err.clear();
    const auto loaded = sm.loadFile(filePath.string(), err);
    ASSERT_TRUE(loaded.has_value());
    EXPECT_EQ(sm.file(*loaded).content, "module sample\n");
}

} // namespace
