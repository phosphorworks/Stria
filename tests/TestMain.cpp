// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <string>
#include <system_error>

namespace TestMainDetail {

class IsolatedCacheEnvironment final : public ::testing::Environment
{
public:
    void SetUp() override
    {
        if (const char* curXdg = std::getenv("XDG_CACHE_HOME"); curXdg != nullptr) {
            m_hadXdg = true;
            m_prevXdg = curXdg;
        }
        if (const char* curCache = std::getenv("STRIA_CACHE_DIR"); curCache != nullptr) {
            m_hadCacheDir = true;
            m_prevCacheDir = curCache;
        }
        m_tempXdg = StriaTest::makeUniqueTempDir("stria_test_xdg");
        if (!m_tempXdg.empty()) {
            ::setenv("XDG_CACHE_HOME", m_tempXdg.c_str(), 1);
        }
        ::unsetenv("STRIA_CACHE_DIR");
    }

    void TearDown() override
    {
        if (m_hadXdg) {
            ::setenv("XDG_CACHE_HOME", m_prevXdg.c_str(), 1);
        } else {
            ::unsetenv("XDG_CACHE_HOME");
        }
        if (m_hadCacheDir) {
            ::setenv("STRIA_CACHE_DIR", m_prevCacheDir.c_str(), 1);
        } else {
            ::unsetenv("STRIA_CACHE_DIR");
        }
        if (!m_tempXdg.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(m_tempXdg, ec);
        }
    }

private:
    std::filesystem::path m_tempXdg;
    std::string m_prevXdg;
    std::string m_prevCacheDir;
    bool m_hadXdg = false;
    bool m_hadCacheDir = false;
};

} // namespace TestMainDetail

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    ::testing::AddGlobalTestEnvironment(new TestMainDetail::IsolatedCacheEnvironment());
    return RUN_ALL_TESTS();
}
