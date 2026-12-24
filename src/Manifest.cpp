// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Manifest.h"

#include <cctype>
#include <charconv>
#include <fstream>
#include <sstream>
#include <system_error>

namespace Stria {

namespace {

std::string_view trimView(std::string_view s)
{
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

// Strip `#` comments outside double-quoted strings.
std::string stripComment(std::string_view line)
{
    std::string out;
    out.reserve(line.size());
    bool inStr = false;
    bool esc = false;
    for (char c : line) {
        if (inStr) {
            out.push_back(c);
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '"') {
                inStr = false;
            }
        } else {
            if (c == '#') {
                break;
            }
            if (c == '"') {
                inStr = true;
            }
            out.push_back(c);
        }
    }
    return out;
}

bool parseTomlString(std::string_view s, std::string& out)
{
    s = trimView(s);
    if (s.size() < 2 || s.front() != '"' || s.back() != '"') {
        return false;
    }
    out.clear();
    out.reserve(s.size() - 2);
    for (size_t i = 1; i + 1 < s.size(); ++i) {
        const char c = s[i];
        if (c == '\\') {
            if (i + 2 >= s.size()) {
                return false;
            }
            const char next = s[++i];
            switch (next) {
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            case '\\':
                out.push_back('\\');
                break;
            case '"':
                out.push_back('"');
                break;
            default:
                return false;
            }
        } else if (c == '"') {
            return false;
        } else {
            out.push_back(c);
        }
    }
    return true;
}

bool isValidPackageName(std::string_view name)
{
    if (name.empty() || name == "." || name == ".." || name.front() == '-' || name.front() == '.') {
        return false;
    }
    for (char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
            || c == '-' || c == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

void updateBracketDepth(std::string_view s, int& brackets, int& braces)
{
    bool inStr = false;
    bool esc = false;
    for (char c : s) {
        if (inStr) {
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '"') {
                inStr = false;
            }
        } else if (c == '"') {
            inStr = true;
        } else if (c == '[') {
            ++brackets;
        } else if (c == ']') {
            --brackets;
        } else if (c == '{') {
            ++braces;
        } else if (c == '}') {
            --braces;
        }
    }
}

bool parseTomlStringArray(std::string_view s, std::vector<std::string>& out)
{
    s = trimView(s);
    if (s.size() < 2 || s.front() != '[' || s.back() != ']') {
        return false;
    }
    s.remove_prefix(1);
    s.remove_suffix(1);
    out.clear();

    size_t pos = 0;
    while (pos < s.size()) {
        while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) {
            ++pos;
        }
        if (pos >= s.size()) {
            break;
        }
        if (s[pos] != '"') {
            return false;
        }
        const size_t start = pos++;
        bool esc = false;
        while (pos < s.size()) {
            const char c = s[pos++];
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '"') {
                break;
            }
        }
        std::string item;
        if (!parseTomlString(s.substr(start, pos - start), item)) {
            return false;
        }
        out.push_back(std::move(item));
        while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) {
            ++pos;
        }
        if (pos < s.size()) {
            if (s[pos] != ',') {
                return false;
            }
            ++pos;
        }
    }
    return true;
}

// Parse `{ path = "..." }` inline table for `[dependencies]`.
bool parseInlinePathTable(std::string_view s, std::string& pathOut)
{
    s = trimView(s);
    if (s.size() < 2 || s.front() != '{' || s.back() != '}') {
        return false;
    }
    s.remove_prefix(1);
    s.remove_suffix(1);
    bool foundPath = false;

    size_t pos = 0;
    while (pos < s.size()) {
        while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) {
            ++pos;
        }
        if (pos >= s.size()) {
            break;
        }
        const size_t eq = s.find('=', pos);
        if (eq == std::string_view::npos) {
            return false;
        }
        const std::string_view key = trimView(s.substr(pos, eq - pos));
        pos = eq + 1;
        while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) {
            ++pos;
        }
        if (pos >= s.size() || s[pos] != '"') {
            // Skip non-string values while respecting nested brackets, braces and quotes.
            int bracketDepth = 0;
            int braceDepth = 0;
            bool inStr = false;
            bool esc = false;
            while (pos < s.size()) {
                const char c = s[pos++];
                if (inStr) {
                    if (esc) {
                        esc = false;
                    } else if (c == '\\') {
                        esc = true;
                    } else if (c == '"') {
                        inStr = false;
                    }
                } else if (c == '"') {
                    inStr = true;
                } else if (c == '[') {
                    ++bracketDepth;
                } else if (c == ']') {
                    if (bracketDepth > 0) {
                        --bracketDepth;
                    }
                } else if (c == '{') {
                    ++braceDepth;
                } else if (c == '}') {
                    if (braceDepth > 0) {
                        --braceDepth;
                    }
                } else if (c == ',' && bracketDepth == 0 && braceDepth == 0) {
                    break;
                }
            }
            continue;
        }
        const size_t vStart = pos++;
        bool esc = false;
        while (pos < s.size()) {
            const char c = s[pos++];
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '"') {
                break;
            }
        }
        std::string val;
        if (!parseTomlString(s.substr(vStart, pos - vStart), val)) {
            return false;
        }
        if (key == "path") {
            pathOut = std::move(val);
            foundPath = true;
        }
        while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) {
            ++pos;
        }
        if (pos < s.size()) {
            if (s[pos] != ',') {
                return false;
            }
            ++pos;
        }
    }
    return foundPath;
}

std::vector<std::string_view> splitSegments(std::string_view s)
{
    std::vector<std::string_view> segs;
    size_t start = 0;
    while (start <= s.size()) {
        const size_t slash = s.find('/', start);
        if (slash == std::string_view::npos) {
            segs.push_back(s.substr(start));
            break;
        }
        segs.push_back(s.substr(start, slash - start));
        start = slash + 1;
    }
    return segs;
}

bool matchSegments(const std::vector<std::string_view>& pat, const std::vector<std::string_view>& path)
{
    size_t pi = 0;
    size_t mi = 0;
    size_t starPi = std::string_view::npos;
    size_t starMi = 0;

    while (mi < path.size()) {
        if (pi < pat.size() && pat[pi] == "**") {
            starPi = pi++;
            starMi = mi;
        } else if (pi < pat.size() && (pat[pi] == "*" || pat[pi] == path[mi])) {
            ++pi;
            ++mi;
        } else if (starPi != std::string_view::npos) {
            pi = starPi + 1;
            mi = ++starMi;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && pat[pi] == "**") {
        ++pi;
    }
    return pi == pat.size();
}

} // namespace

bool loadManifest(const std::filesystem::path& path, Manifest& out, DiagSink& diags)
{
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        diags.error("E_MANIFEST_OPEN", Span{}, "failed to open manifest '" + path.string() + "'");
        return false;
    }

    out = Manifest{};
    std::error_code ec;
    const auto canon = std::filesystem::weakly_canonical(path, ec);
    out.manifestPath = ec ? path : canon;
    out.rootDir = out.manifestPath.parent_path();

    enum class Section : uint8_t {
        Root,
        Package,
        Dependencies,
        DepRule,
        Test,
        Other,
    };

    Section section = Section::Root;
    std::string rawLine;
    std::string logicalLine;
    uint32_t lineNo = 0;
    uint32_t stmtStartLine = 0;
    int openBrackets = 0;
    int openBraces = 0;
    bool hasExplicitSrcDir = false;

    while (std::getline(in, rawLine)) {
        ++lineNo;
        const std::string stripped = stripComment(rawLine);
        const std::string_view trimmed = trimView(stripped);
        if (trimmed.empty()) {
            continue;
        }
        if (logicalLine.empty()) {
            stmtStartLine = lineNo;
            logicalLine = std::string(trimmed);
        } else {
            logicalLine.push_back(' ');
            logicalLine.append(trimmed);
        }
        updateBracketDepth(trimmed, openBrackets, openBraces);
        if (openBrackets > 0 || openBraces > 0) {
            continue;
        }
        const std::string ownedLine = std::move(logicalLine);
        logicalLine.clear();
        openBrackets = 0;
        openBraces = 0;
        const std::string_view line = trimView(ownedLine);
        const uint32_t errLine = stmtStartLine;

        if (line.starts_with("[[") && line.ends_with("]]")) {
            const std::string_view secName = trimView(line.substr(2, line.size() - 4));
            if (secName == "dep_rules") {
                section = Section::DepRule;
                out.depRules.emplace_back();
            } else {
                section = Section::Other;
            }
            continue;
        }

        if (line.starts_with('[') && line.ends_with(']')) {
            const std::string_view secName = trimView(line.substr(1, line.size() - 2));
            if (secName == "package") {
                section = Section::Package;
            } else if (secName == "dependencies") {
                section = Section::Dependencies;
            } else if (secName == "test") {
                section = Section::Test;
            } else {
                section = Section::Other;
            }
            continue;
        }

        const size_t eq = line.find('=');
        if (eq == std::string_view::npos) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        path.string() + ":" + std::to_string(errLine) + ": expected 'key = value' in stria.toml");
            return false;
        }
        const std::string_view key = trimView(line.substr(0, eq));
        const std::string_view val = trimView(line.substr(eq + 1));

        if (section == Section::Package) {
            if (key == "name") {
                if (!parseTomlString(val, out.packageName) || !isValidPackageName(out.packageName)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": invalid 'package.name' (must be a non-empty identifier without path separators "
                                      "or leading '-')");
                    return false;
                }
            } else if (key == "version") {
                if (!parseTomlString(val, out.packageVersion)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string for 'package.version'");
                    return false;
                }
            } else if (key == "edition") {
                if (!parseTomlString(val, out.edition)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string for 'package.edition'");
                    return false;
                }
            } else if (key == "src_dir") {
                if (!parseTomlString(val, out.srcDir)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string for 'package.src_dir'");
                    return false;
                }
                hasExplicitSrcDir = true;
            } else if (key == "entry") {
                if (!parseTomlString(val, out.entry)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string for 'package.entry'");
                    return false;
                }
            } else if (key == "ffi_modules") {
                if (!parseTomlStringArray(val, out.ffiModules)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'package.ffi_modules'");
                    return false;
                }
            } else if (key == "allow_ffi_deps") {
                if (!parseTomlStringArray(val, out.allowFfiDeps)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'package.allow_ffi_deps'");
                    return false;
                }
            }
        } else if (section == Section::Dependencies) {
            std::string_view depAlias = key;
            std::string relPath;
            if (key.ends_with(".path")) {
                depAlias = trimView(key.substr(0, key.size() - 5));
                if (depAlias.empty() || !parseTomlString(val, relPath)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine) + ": expected string for '"
                                    + std::string(key) + "'");
                    return false;
                }
            } else if (!parseInlinePathTable(val, relPath)) {
                diags.error("E_MANIFEST_PARSE", Span{},
                            path.string() + ":" + std::to_string(errLine)
                                + ": expected `{ path = \"...\" }` for dependency '" + std::string(key) + "'");
                return false;
            }
            std::filesystem::path depRoot = out.rootDir / relPath;
            std::error_code depEc;
            const auto depCanon = std::filesystem::weakly_canonical(depRoot, depEc);
            out.pathDeps.push_back(PathDependency{std::string(depAlias), depEc ? depRoot : depCanon});
        } else if (section == Section::DepRule) {
            auto& rule = out.depRules.back();
            if (key == "from") {
                if (val.starts_with('[')) {
                    if (!parseTomlStringArray(val, rule.from)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine)
                                        + ": expected string or string array for 'dep_rules.from'");
                        return false;
                    }
                } else {
                    std::string single;
                    if (!parseTomlString(val, single)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine)
                                        + ": expected string or string array for 'dep_rules.from'");
                        return false;
                    }
                    rule.from.clear();
                    rule.from.push_back(std::move(single));
                }
            } else if (key == "forbid_transitive") {
                if (!parseTomlStringArray(val, rule.forbidTransitive)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'dep_rules.forbid_transitive'");
                    return false;
                }
            }
        } else if (section == Section::Test) {
            if (key == "no_tests") {
                std::string mode;
                if (!parseTomlString(val, mode) || (mode != "error" && mode != "ok" && mode != "warn")) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected \"error\", \"ok\", or \"warn\" for 'test.no_tests'");
                    return false;
                }
                out.noTests = std::move(mode);
            } else if (key == "truncate_diff") {
                uint32_t td = 0;
                const auto [ptr, parseEc] = std::from_chars(val.data(), val.data() + val.size(), td);
                if (parseEc != std::errc{} || ptr != val.data() + val.size()) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected non-negative integer for 'test.truncate_diff'");
                    return false;
                }
                out.truncateDiff = td;
            }
        }
    }

    if (!logicalLine.empty()) {
        diags.error("E_MANIFEST_PARSE", Span{},
                    path.string() + ":" + std::to_string(stmtStartLine) + ": unclosed '[' or '{' in stria.toml");
        return false;
    }

    if (!hasExplicitSrcDir) {
        std::error_code dirEc;
        if (!std::filesystem::is_directory(out.rootDir / "src", dirEc)) {
            out.srcDir = ".";
        }
    }
    return true;
}

std::optional<std::filesystem::path> findManifestUpward(const std::filesystem::path& startDir)
{
    std::error_code ec;
    std::filesystem::path seed = startDir;
    if (seed.empty()) {
        seed = std::filesystem::current_path(ec);
        if (ec || seed.empty()) {
            return std::nullopt;
        }
    }
    std::filesystem::path cur = std::filesystem::weakly_canonical(seed, ec);
    if (ec || cur.empty()) {
        cur = seed;
    }
    if (!std::filesystem::is_directory(cur, ec)) {
        cur = cur.parent_path();
    }
    while (!cur.empty()) {
        const auto candidate = cur / "stria.toml";
        if (std::filesystem::is_regular_file(candidate, ec)) {
            return candidate;
        }
        const auto parent = cur.parent_path();
        if (parent == cur) {
            break;
        }
        cur = parent;
    }
    return std::nullopt;
}

bool matchModuleGlob(std::string_view pattern, std::string_view modPath)
{
    if (pattern.empty() || modPath.empty()) {
        return false;
    }
    const auto patSegs = splitSegments(pattern);
    const auto modSegs = splitSegments(modPath);
    return matchSegments(patSegs, modSegs);
}

} // namespace Stria
