// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "TestHelpers.h"

#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace StriaSelfHost {

inline bool copyDirExcludingCache(const std::filesystem::path& src, const std::filesystem::path& dst,
                                  std::string& errOut)
{
    std::error_code ec;
    std::filesystem::create_directories(dst, ec);
    if (ec) {
        errOut = ec.message();
        return false;
    }
    for (const auto& entry : std::filesystem::recursive_directory_iterator(src, ec)) {
        if (ec) {
            errOut = ec.message();
            return false;
        }
        const auto rel = std::filesystem::relative(entry.path(), src, ec);
        if (ec) {
            errOut = ec.message();
            return false;
        }
        if (rel.begin() != rel.end() && *rel.begin() == ".stria-cache") {
            continue;
        }
        const auto target = dst / rel;
        if (entry.is_directory()) {
            std::filesystem::create_directories(target, ec);
        } else if (entry.is_regular_file()) {
            std::filesystem::create_directories(target.parent_path(), ec);
            if (!ec) {
                std::filesystem::copy_file(entry.path(), target, std::filesystem::copy_options::overwrite_existing, ec);
            }
        }
        if (ec) {
            errOut = ec.message();
            return false;
        }
    }
    return true;
}

inline void addActiveSanitizerFlags([[maybe_unused]] std::vector<std::string>& args)
{
#if defined(__SANITIZE_ADDRESS__)
    args.emplace_back("-fsanitize=address,undefined");
    args.emplace_back("-fno-sanitize-recover=all");
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
    args.emplace_back("-fsanitize=address,undefined");
    args.emplace_back("-fno-sanitize-recover=all");
#endif
#endif
}

inline uint64_t extractJsonUint(std::string_view json, std::string_view key)
{
    const std::string needle = "\"" + std::string(key) + "\":";
    const size_t pos = json.find(needle);
    if (pos == std::string_view::npos) {
        return 0;
    }
    size_t i = pos + needle.size();
    uint64_t val = 0;
    while (i < json.size() && std::isdigit(static_cast<unsigned char>(json[i]))) {
        val = (val * 10ULL) + static_cast<uint64_t>(json[i] - '0');
        ++i;
    }
    return val;
}

inline bool readFileBytes(const std::filesystem::path& path, std::string& out)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    std::ostringstream oss;
    oss << in.rdbuf();
    out = oss.str();
    return in.good() || in.eof();
}

inline bool buildStandaloneProgram(const std::filesystem::path& cPath, const std::string& cc,
                                   const std::filesystem::path& outBin, std::string& errOut)
{
    std::vector<std::string> args = {
        cc,    "-std=c11",     "-Wall", "-Wextra",       "-Wpedantic", "-Werror",
        "-O2", cPath.string(), "-o",    outBin.string(), "-lm",
    };
    addActiveSanitizerFlags(args);
    const StriaTest::ProcResult res = StriaTest::runCommand(args);
    if (res.exitCode != 0 || !res.stderrText.empty()) {
        errOut = res.stderrText;
        return false;
    }
    return true;
}

inline bool buildSelfHostGen2(const std::filesystem::path& workRoot, const std::filesystem::path& projDir,
                              const std::string& cc, std::filesystem::path& gen2Out, std::string& errOut)
{
    const auto bootC = workRoot / "bootstrap.c";
    const StriaTest::ProcResult bootEmit =
        StriaTest::runCommand({STRIA_BIN_PATH, "emit-c", projDir.string(), "-o", bootC.string()});
    if (bootEmit.exitCode != 0 || !bootEmit.stderrText.empty()) {
        errOut = "bootstrap emit-c failed: " + bootEmit.stderrText;
        return false;
    }

    const auto gen1Bin = workRoot / "stria_gen1";
    if (!buildStandaloneProgram(bootC, cc, gen1Bin, errOut)) {
        return false;
    }

    const auto gen1C = workRoot / "gen1.c";
    const StriaTest::ProcResult gen1Emit =
        StriaTest::runCommand({gen1Bin.string(), "emit-c", projDir.string(), "-o", gen1C.string()});
    if (gen1Emit.exitCode != 0 || !gen1Emit.stderrText.empty()) {
        errOut = "gen1 emit-c failed: " + gen1Emit.stderrText;
        return false;
    }

    gen2Out = workRoot / "stria_gen2";
    return buildStandaloneProgram(gen1C, cc, gen2Out, errOut);
}

} // namespace StriaSelfHost
