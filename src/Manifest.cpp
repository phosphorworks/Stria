// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Manifest.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <fstream>
#include <limits>
#include <sstream>
#include <system_error>
#include <unordered_map>
#include <unordered_set>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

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
            case 'b':
                out.push_back('\b');
                break;
            case 'f':
                out.push_back('\f');
                break;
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
            case 'u':
            case 'U': {
                const size_t digits = (next == 'u') ? 4U : 8U;
                if (i + digits + 1U >= s.size()) {
                    return false;
                }
                uint32_t cp = 0;
                for (size_t d = 0; d < digits; ++d) {
                    const char h = s[++i];
                    uint32_t v = 0;
                    if (h >= '0' && h <= '9') {
                        v = static_cast<uint32_t>(h - '0');
                    } else if (h >= 'a' && h <= 'f') {
                        v = static_cast<uint32_t>(h - 'a' + 10);
                    } else if (h >= 'A' && h <= 'F') {
                        v = static_cast<uint32_t>(h - 'A' + 10);
                    } else {
                        return false;
                    }
                    cp = (cp << 4U) | v;
                }
                if (cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
                    return false;
                }
                if (cp <= 0x7FU) {
                    out.push_back(static_cast<char>(cp));
                } else if (cp <= 0x7FFU) {
                    out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
                    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
                } else if (cp <= 0xFFFFU) {
                    out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
                    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
                    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
                } else {
                    out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
                    out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
                    out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
                    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
                }
                break;
            }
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

bool parseTomlKey(std::string_view raw, std::string& out)
{
    raw = trimView(raw);
    if (raw.empty()) {
        return false;
    }
    if (raw.front() == '"') {
        return parseTomlString(raw, out);
    }
    if (raw.front() == '\'') {
        if (raw.size() < 2U || raw.back() != '\'') {
            return false;
        }
        const std::string_view inner = raw.substr(1U, raw.size() - 2U);
        if (inner.find('\'') != std::string_view::npos) {
            return false;
        }
        out.assign(inner);
        return true;
    }
    for (char c : raw) {
        const bool ok =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) {
            return false;
        }
    }
    out.assign(raw);
    return true;
}

size_t findUnquotedChar(std::string_view s, char target, bool findLast = false)
{
    bool inDouble = false;
    bool inSingle = false;
    bool esc = false;
    size_t found = std::string_view::npos;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (inDouble) {
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '"') {
                inDouble = false;
            }
        } else if (inSingle) {
            if (c == '\'') {
                inSingle = false;
            }
        } else {
            if (c == target) {
                if (!findLast) {
                    return i;
                }
                found = i;
            } else if (c == '"') {
                inDouble = true;
            } else if (c == '\'') {
                inSingle = true;
            }
        }
    }
    return found;
}

std::string toLowerAscii(std::string_view s)
{
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return out;
}

bool pathIsStrictlyInside(const std::filesystem::path& child, const std::filesystem::path& root)
{
    std::error_code rootEc;
    const auto canonRoot = std::filesystem::weakly_canonical(root, rootEc);
    if (rootEc) {
        return false;
    }
    std::error_code childEc;
    const auto canonChild = std::filesystem::weakly_canonical(child, childEc);
    if (childEc) {
        return false;
    }

    std::string rStr = canonRoot.generic_string();
    std::string cStr = canonChild.generic_string();
    while (rStr.size() > 1U && rStr.back() == '/') {
        rStr.pop_back();
    }
    while (cStr.size() > 1U && cStr.back() == '/') {
        cStr.pop_back();
    }
    if (cStr == rStr) {
        return false;
    }
    if (rStr == "/") {
        return cStr.size() > 1U && cStr.front() == '/';
    }
    return cStr.size() > rStr.size() + 1U && cStr.starts_with(rStr) && cStr[rStr.size()] == '/';
}

// Parse `{ k = "v", ... }` inline table of string values, rejecting duplicate keys.
bool parseInlineStringTable(std::string_view s, std::vector<std::pair<std::string, std::string>>& out)
{
    out.clear();
    s = trimView(s);
    if (s.size() < 2 || s.front() != '{' || s.back() != '}') {
        return false;
    }
    s.remove_prefix(1);
    s.remove_suffix(1);

    std::unordered_set<std::string> seenKeys;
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
        if (key.empty() || !seenKeys.insert(std::string(key)).second) {
            return false;
        }
        pos = eq + 1;
        while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) {
            ++pos;
        }
        if (pos >= s.size() || s[pos] != '"') {
            if (key == "path" || key == "git" || key == "rev" || key == "subdir" || key == "url" || key == "sha256"
                || key == "registry" || key == "version" || key == "package" || key == "index" || key == "branch"
                || key == "tag") {
                return false;
            }
            // Skip non-string metadata values (e.g. `features = [...]`) while respecting brackets/braces/quotes.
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
        bool closed = false;
        while (pos < s.size()) {
            const char c = s[pos++];
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '"') {
                closed = true;
                break;
            }
        }
        if (!closed) {
            return false;
        }
        std::string val;
        if (!parseTomlString(s.substr(vStart, pos - vStart), val)) {
            return false;
        }
        out.emplace_back(std::string(key), std::move(val));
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
    return !out.empty();
}

bool finalizeDependencyEntry(const std::filesystem::path& manifestPath, uint32_t errLine, std::string_view alias,
                             const std::vector<std::pair<std::string, std::string>>& fields, Manifest& out,
                             DiagSink& diags)
{
    if (!isValidPackageName(alias)) {
        diags.error("E_MANIFEST_PARSE", Span{},
                    manifestPath.string() + ":" + std::to_string(errLine) + ": invalid dependency name '"
                        + std::string(alias) + "'");
        return false;
    }

    std::unordered_map<std::string, std::string> kv;
    for (const auto& [k, v] : fields) {
        if (!kv.emplace(k, v).second) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        manifestPath.string() + ":" + std::to_string(errLine) + ": duplicate key '" + k
                            + "' in dependency '" + std::string(alias) + "'");
            return false;
        }
    }

    const bool hasPath = kv.contains("path");
    const bool hasGit = kv.contains("git");
    const bool hasUrl = kv.contains("url");
    const bool hasRegistry = kv.contains("registry");
    const int kindCount = (hasPath ? 1 : 0) + (hasGit ? 1 : 0) + (hasUrl ? 1 : 0) + (hasRegistry ? 1 : 0);
    if (kindCount != 1) {
        diags.error("E_MANIFEST_PARSE", Span{},
                    manifestPath.string() + ":" + std::to_string(errLine) + ": dependency '" + std::string(alias)
                        + "' must specify exactly one of 'path', 'git', 'url', or 'registry'");
        return false;
    }

    DependencySpec spec;
    spec.alias = std::string(alias);

    if (hasPath) {
        for (const auto& [k, v] : kv) {
            if (k == "subdir") {
                diags.error("E_MANIFEST_PARSE", Span{},
                            manifestPath.string() + ":" + std::to_string(errLine)
                                + ": 'subdir' is supported only for git dependencies (dependency '" + spec.alias
                                + "')");
                return false;
            }
            if (k != "path") {
                diags.error("E_MANIFEST_PARSE", Span{},
                            manifestPath.string() + ":" + std::to_string(errLine) + ": unexpected key '" + k
                                + "' in path dependency '" + spec.alias + "'");
                return false;
            }
        }
        const std::string& relPath = kv["path"];
        if (relPath.empty()) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        manifestPath.string() + ":" + std::to_string(errLine) + ": empty 'path' for dependency '"
                            + spec.alias + "'");
            return false;
        }
        std::filesystem::path depRoot = out.rootDir / relPath;
        std::error_code depEc;
        const auto depCanon = std::filesystem::weakly_canonical(depRoot, depEc);
        spec.kind = DepKind::Path;
        spec.rawPath = relPath;
        spec.path = depEc ? depRoot : depCanon;
        out.pathDeps.push_back(PathDependency{spec.alias, spec.path});
        out.deps.push_back(std::move(spec));
        return true;
    }

    if (hasGit) {
        for (const auto& [k, v] : kv) {
            if (k != "git" && k != "rev" && k != "subdir") {
                diags.error("E_MANIFEST_PARSE", Span{},
                            manifestPath.string() + ":" + std::to_string(errLine) + ": unsupported key '" + k
                                + "' in git dependency '" + spec.alias + "' (git dependencies require pinned 'rev')");
                return false;
            }
        }
        const std::string& gitUrl = kv["git"];
        if (!isSafeGitUrl(gitUrl)) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        manifestPath.string() + ":" + std::to_string(errLine) + ": invalid git URL '" + gitUrl
                            + "' for dependency '" + spec.alias + "'");
            return false;
        }
        const auto revIt = kv.find("rev");
        if (revIt == kv.end() || !isValidHexString(revIt->second, 40U)) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        manifestPath.string() + ":" + std::to_string(errLine) + ": git dependency '" + spec.alias
                            + "' requires a pinned 40-character hexadecimal 'rev'");
            return false;
        }
        if (const auto subIt = kv.find("subdir"); subIt != kv.end()) {
            if (!isValidGitSubdir(subIt->second)) {
                diags.error("E_MANIFEST_PARSE", Span{},
                            manifestPath.string() + ":" + std::to_string(errLine) + ": invalid 'subdir' '"
                                + subIt->second + "' in git dependency '" + spec.alias + "'");
                return false;
            }
            spec.subdir = subIt->second;
        }
        spec.kind = DepKind::Git;
        spec.gitUrl = gitUrl;
        spec.rev = toLowerAscii(revIt->second);
        out.deps.push_back(std::move(spec));
        return true;
    }

    if (hasUrl) {
        for (const auto& [k, v] : kv) {
            if (k == "subdir") {
                diags.error("E_MANIFEST_PARSE", Span{},
                            manifestPath.string() + ":" + std::to_string(errLine)
                                + ": 'subdir' is supported only for git dependencies (dependency '" + spec.alias
                                + "')");
                return false;
            }
            if (k != "url" && k != "sha256") {
                diags.error("E_MANIFEST_PARSE", Span{},
                            manifestPath.string() + ":" + std::to_string(errLine) + ": unexpected key '" + k
                                + "' in url dependency '" + spec.alias + "'");
                return false;
            }
        }
        const std::string& url = kv["url"];
        if (!isSafeArchiveUrl(url)) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        manifestPath.string() + ":" + std::to_string(errLine) + ": invalid archive URL '" + url
                            + "' for dependency '" + spec.alias + "'");
            return false;
        }
        const auto shaIt = kv.find("sha256");
        if (shaIt == kv.end() || !isValidHexString(shaIt->second, 64U)) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        manifestPath.string() + ":" + std::to_string(errLine) + ": url dependency '" + spec.alias
                            + "' requires a pinned 64-character hexadecimal 'sha256'");
            return false;
        }
        spec.kind = DepKind::Url;
        spec.url = url;
        spec.sha256 = toLowerAscii(shaIt->second);
        out.deps.push_back(std::move(spec));
        return true;
    }

    // Registry dependency
    for (const auto& [k, v] : kv) {
        if (k == "subdir") {
            diags.error("E_MANIFEST_PARSE", Span{},
                        manifestPath.string() + ":" + std::to_string(errLine)
                            + ": 'subdir' is supported only for git dependencies (dependency '" + spec.alias + "')");
            return false;
        }
        if (k != "registry" && k != "version" && k != "package") {
            diags.error("E_MANIFEST_PARSE", Span{},
                        manifestPath.string() + ":" + std::to_string(errLine) + ": unexpected key '" + k
                            + "' in registry dependency '" + spec.alias + "'");
            return false;
        }
    }
    const std::string& regName = kv["registry"];
    if (!isValidPackageName(regName)) {
        diags.error("E_MANIFEST_PARSE", Span{},
                    manifestPath.string() + ":" + std::to_string(errLine) + ": invalid registry name '" + regName
                        + "' for dependency '" + spec.alias + "'");
        return false;
    }
    const auto verIt = kv.find("version");
    if (verIt == kv.end() || !isValidSemver(verIt->second)) {
        diags.error("E_MANIFEST_PARSE", Span{},
                    manifestPath.string() + ":" + std::to_string(errLine) + ": registry dependency '" + spec.alias
                        + "' requires a valid SemVer 'version'");
        return false;
    }
    std::string pkgName = spec.alias;
    if (const auto pkgIt = kv.find("package"); pkgIt != kv.end()) {
        if (!isValidPackageName(pkgIt->second)) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        manifestPath.string() + ":" + std::to_string(errLine) + ": invalid package name '"
                            + pkgIt->second + "' for dependency '" + spec.alias + "'");
            return false;
        }
        pkgName = pkgIt->second;
    }
    spec.kind = DepKind::Registry;
    spec.registry = regName;
    spec.version = verIt->second;
    spec.package = std::move(pkgName);
    out.deps.push_back(std::move(spec));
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
        Workspace,
        Registries,
        Vendor,
        Dependencies,
        DepSubtable,
        DepRule,
        CHeader,
        CSource,
        CppHeader,
        Codegen,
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
    std::string activeDepSubAlias;
    uint32_t activeDepSubLine = 0;
    std::vector<std::pair<std::string, std::string>> activeDepSubFields;
    std::unordered_set<std::string> seenDepAliases;
    std::unordered_set<std::string> seenRegistryNames;

    auto flushDepSubtable = [&]() -> bool {
        if (activeDepSubAlias.empty()) {
            return true;
        }
        if (!seenDepAliases.insert(activeDepSubAlias).second) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        path.string() + ":" + std::to_string(activeDepSubLine) + ": duplicate dependency '"
                            + activeDepSubAlias + "'");
            return false;
        }
        const bool ok =
            finalizeDependencyEntry(path, activeDepSubLine, activeDepSubAlias, activeDepSubFields, out, diags);
        activeDepSubAlias.clear();
        activeDepSubFields.clear();
        return ok;
    };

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
            if (!flushDepSubtable()) {
                return false;
            }
            const std::string_view secName = trimView(line.substr(2, line.size() - 4));
            if (secName == "dep_rules") {
                section = Section::DepRule;
                out.depRules.emplace_back();
            } else if (secName == "c_headers") {
                section = Section::CHeader;
                out.cHeaders.emplace_back();
            } else if (secName == "c_sources") {
                section = Section::CSource;
                out.cSources.emplace_back();
            } else if (secName == "cpp_headers") {
                section = Section::CppHeader;
                out.cppHeaders.emplace_back();
            } else if (secName == "codegen") {
                section = Section::Codegen;
                out.codegen.emplace_back();
            } else {
                section = Section::Other;
            }
            continue;
        }

        if (line.starts_with('[') && line.ends_with(']')) {
            if (!flushDepSubtable()) {
                return false;
            }
            const std::string_view secName = trimView(line.substr(1, line.size() - 2));
            if (secName == "package") {
                section = Section::Package;
            } else if (secName == "workspace") {
                section = Section::Workspace;
                out.hasWorkspace = true;
            } else if (secName == "registries") {
                section = Section::Registries;
            } else if (secName == "vendor") {
                section = Section::Vendor;
            } else if (secName == "dependencies") {
                section = Section::Dependencies;
            } else if (secName.starts_with("dependencies.")) {
                const std::string_view rawSubAlias = trimView(secName.substr(13));
                std::string subAlias;
                if (rawSubAlias.empty() || !parseTomlKey(rawSubAlias, subAlias) || subAlias.empty()) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine) + ": invalid dependency table name '"
                                    + std::string(rawSubAlias) + "'");
                    return false;
                }
                section = Section::DepSubtable;
                activeDepSubAlias = std::move(subAlias);
                activeDepSubLine = errLine;
                activeDepSubFields.clear();
            } else if (secName == "test") {
                section = Section::Test;
            } else {
                section = Section::Other;
            }
            continue;
        }

        const size_t eq = findUnquotedChar(line, '=');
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
        } else if (section == Section::Workspace) {
            if (key == "members") {
                std::vector<std::string> members;
                if (!parseTomlStringArray(val, members)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'workspace.members'");
                    return false;
                }
                std::unordered_set<std::string> seenMembers;
                std::unordered_set<std::string> seenCanonMembers;
                out.workspaceMembers.clear();
                for (const auto& mPath : members) {
                    if (!isSafeRelativePath(mPath)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe workspace member path '"
                                        + mPath + "'");
                        return false;
                    }
                    const std::filesystem::path fullMember = out.rootDir / mPath;
                    if (!pathIsStrictlyInside(fullMember, out.rootDir)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": workspace member path '" + mPath
                                        + "' escapes workspace root");
                        return false;
                    }
                    std::error_code memEc;
                    const auto canonMember = std::filesystem::weakly_canonical(fullMember, memEc);
                    if (memEc) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine)
                                        + ": failed to canonicalize workspace member '" + mPath + "'");
                        return false;
                    }
                    std::string normKey = std::filesystem::path(mPath).lexically_normal().generic_string();
                    while (normKey.size() > 1U && normKey.back() == '/') {
                        normKey.pop_back();
                    }
                    if (!seenMembers.insert(normKey).second
                        || !seenCanonMembers.insert(canonMember.generic_string()).second) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": duplicate workspace member '"
                                        + mPath + "'");
                        return false;
                    }
                    out.workspaceMembers.push_back(normKey);
                }
            }
        } else if (section == Section::Vendor) {
            if (key == "dir") {
                std::string dirVal;
                if (!parseTomlString(val, dirVal) || !isSafeRelativePath(dirVal)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected safe relative path string for 'vendor.dir'");
                    return false;
                }
                const std::filesystem::path fullVendor = out.rootDir / dirVal;
                if (!pathIsStrictlyInside(fullVendor, out.rootDir)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine) + ": vendor directory '" + dirVal
                                    + "' escapes project root");
                    return false;
                }
                out.vendorDir = std::filesystem::path(dirVal).lexically_normal().generic_string();
                out.hasVendorDir = true;
            }
        } else if (section == Section::Registries) {
            std::string regName;
            if (!parseTomlKey(key, regName) || !isValidPackageName(regName)) {
                diags.error("E_MANIFEST_PARSE", Span{},
                            path.string() + ":" + std::to_string(errLine) + ": invalid registry name '"
                                + std::string(key) + "'");
                return false;
            }
            if (!seenRegistryNames.insert(regName).second) {
                diags.error("E_MANIFEST_PARSE", Span{},
                            path.string() + ":" + std::to_string(errLine) + ": duplicate registry '" + regName + "'");
                return false;
            }
            RegistrySpec reg;
            reg.name = std::move(regName);
            if (val.starts_with('"')) {
                std::string urlStr;
                if (!parseTomlString(val, urlStr) || !isSafeGitUrl(urlStr)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine) + ": invalid registry index URL for '"
                                    + reg.name + "'");
                    return false;
                }
                reg.indexUrl = std::move(urlStr);
                reg.isLocalPath = false;
            } else {
                std::vector<std::pair<std::string, std::string>> fields;
                if (!parseInlineStringTable(val, fields)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine) + ": invalid registry specification for '"
                                    + reg.name + "'");
                    return false;
                }
                std::unordered_map<std::string, std::string> kv(fields.begin(), fields.end());
                const bool hasPath = kv.contains("path");
                const bool hasIndex = kv.contains("index");
                const bool hasGit = kv.contains("git");
                if ((hasPath ? 1 : 0) + (hasIndex ? 1 : 0) + (hasGit ? 1 : 0) != 1 || kv.size() != 1U) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine) + ": registry '" + reg.name
                                    + "' must specify exactly one of 'index', 'git', or 'path'");
                    return false;
                }
                if (hasPath) {
                    const std::string& pStr = kv["path"];
                    if (pStr.empty() || pStr.front() == '-') {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": invalid path for registry '"
                                        + reg.name + "'");
                        return false;
                    }
                    std::filesystem::path regRoot = out.rootDir / pStr;
                    std::error_code regEc;
                    const auto regCanon = std::filesystem::weakly_canonical(regRoot, regEc);
                    reg.localPath = regEc ? regRoot : regCanon;
                    reg.isLocalPath = true;
                } else {
                    const std::string& uStr = hasIndex ? kv["index"] : kv["git"];
                    if (!isSafeGitUrl(uStr)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": invalid git/index URL for '"
                                        + reg.name + "'");
                        return false;
                    }
                    reg.indexUrl = uStr;
                    reg.isLocalPath = false;
                }
            }
            out.registries.push_back(std::move(reg));
        } else if (section == Section::Dependencies) {
            std::string depAlias;
            std::vector<std::pair<std::string, std::string>> fields;
            const size_t lastDot = findUnquotedChar(key, '.', /*findLast=*/true);
            if (lastDot != std::string_view::npos && trimView(key.substr(lastDot + 1U)) == "path") {
                const std::string_view rawAlias = trimView(key.substr(0, lastDot));
                std::string relPath;
                if (!parseTomlKey(rawAlias, depAlias) || depAlias.empty() || !parseTomlString(val, relPath)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine) + ": expected string for '"
                                    + std::string(key) + "'");
                    return false;
                }
                fields.emplace_back("path", std::move(relPath));
            } else {
                if (!parseTomlKey(key, depAlias) || depAlias.empty()) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine) + ": invalid dependency key '"
                                    + std::string(key) + "'");
                    return false;
                }
                if (!parseInlineStringTable(val, fields)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected inline dependency table for '" + std::string(key) + "'");
                    return false;
                }
            }
            if (!seenDepAliases.insert(depAlias).second) {
                diags.error("E_MANIFEST_PARSE", Span{},
                            path.string() + ":" + std::to_string(errLine) + ": duplicate dependency '" + depAlias
                                + "'");
                return false;
            }
            if (!finalizeDependencyEntry(path, errLine, depAlias, fields, out, diags)) {
                return false;
            }
        } else if (section == Section::DepSubtable) {
            std::string strVal;
            if (!parseTomlString(val, strVal)) {
                diags.error("E_MANIFEST_PARSE", Span{},
                            path.string() + ":" + std::to_string(errLine) + ": expected string value for '"
                                + std::string(key) + "' in [dependencies." + activeDepSubAlias + "]");
                return false;
            }
            activeDepSubFields.emplace_back(std::string(key), std::move(strVal));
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
        } else if (section == Section::CHeader) {
            auto& entry = out.cHeaders.back();
            if (key == "module") {
                if (!parseTomlString(val, entry.module) || entry.module.empty()) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected non-empty string for 'c_headers.module'");
                    return false;
                }
            } else if (key == "header") {
                if (!parseTomlString(val, entry.header) || !isSafeRelativePath(entry.header)
                    || !isSafeHeaderIncludePath(entry.header)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": invalid header path for 'c_headers.header'");
                    return false;
                }
            } else if (key == "include_dirs") {
                if (!parseTomlStringArray(val, entry.includeDirs)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'c_headers.include_dirs'");
                    return false;
                }
                for (const auto& d : entry.includeDirs) {
                    if (!isSafeRelativePath(d)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe include directory '" + d
                                        + "' in 'c_headers.include_dirs'");
                        return false;
                    }
                }
            } else if (key == "defines") {
                if (!parseTomlStringArray(val, entry.defines)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'c_headers.defines'");
                    return false;
                }
                for (const auto& def : entry.defines) {
                    if (!isSafeDefineString(def)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe define '" + def
                                        + "' in 'c_headers.defines'");
                        return false;
                    }
                }
            } else if (key == "pkg_config") {
                if (!parseTomlStringArray(val, entry.pkgConfig)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'c_headers.pkg_config'");
                    return false;
                }
                for (const auto& pkg : entry.pkgConfig) {
                    if (!isSafeFfiIdentifier(pkg)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe pkg-config name '" + pkg
                                        + "' in 'c_headers.pkg_config'");
                        return false;
                    }
                }
            } else if (key == "link_libs") {
                if (!parseTomlStringArray(val, entry.linkLibs)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'c_headers.link_libs'");
                    return false;
                }
                for (const auto& lib : entry.linkLibs) {
                    if (!isSafeFfiIdentifier(lib)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe library name '" + lib
                                        + "' in 'c_headers.link_libs'");
                        return false;
                    }
                }
            }
        } else if (section == Section::CSource) {
            auto& entry = out.cSources.back();
            if (key == "module") {
                if (!parseTomlString(val, entry.module) || entry.module.empty()) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected non-empty string for 'c_sources.module'");
                    return false;
                }
            } else if (key == "files") {
                if (!parseTomlStringArray(val, entry.files)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'c_sources.files'");
                    return false;
                }
                for (const auto& f : entry.files) {
                    if (!isSafeRelativePath(f)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe C source path '" + f
                                        + "' in 'c_sources.files'");
                        return false;
                    }
                }
            } else if (key == "include_dirs") {
                if (!parseTomlStringArray(val, entry.includeDirs)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'c_sources.include_dirs'");
                    return false;
                }
                for (const auto& d : entry.includeDirs) {
                    if (!isSafeRelativePath(d)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe include directory '" + d
                                        + "' in 'c_sources.include_dirs'");
                        return false;
                    }
                }
            } else if (key == "defines") {
                if (!parseTomlStringArray(val, entry.defines)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'c_sources.defines'");
                    return false;
                }
                for (const auto& def : entry.defines) {
                    if (!isSafeDefineString(def)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe define '" + def
                                        + "' in 'c_sources.defines'");
                        return false;
                    }
                }
            }
        } else if (section == Section::CppHeader) {
            auto& entry = out.cppHeaders.back();
            if (key == "module") {
                if (!parseTomlString(val, entry.module) || entry.module.empty()) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected non-empty string for 'cpp_headers.module'");
                    return false;
                }
            } else if (key == "header") {
                if (!parseTomlString(val, entry.header) || !isSafeRelativePath(entry.header)
                    || !isSafeHeaderIncludePath(entry.header)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": invalid header path for 'cpp_headers.header'");
                    return false;
                }
            } else if (key == "std") {
                if (!parseTomlString(val, entry.std) || !isSafeCppStd(entry.std)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": invalid C++ standard for 'cpp_headers.std'");
                    return false;
                }
            } else if (key == "include_dirs") {
                if (!parseTomlStringArray(val, entry.includeDirs)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'cpp_headers.include_dirs'");
                    return false;
                }
                for (const auto& d : entry.includeDirs) {
                    if (!isSafeRelativePath(d)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe include directory '" + d
                                        + "' in 'cpp_headers.include_dirs'");
                        return false;
                    }
                }
            } else if (key == "defines") {
                if (!parseTomlStringArray(val, entry.defines)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'cpp_headers.defines'");
                    return false;
                }
                for (const auto& def : entry.defines) {
                    if (!isSafeDefineString(def)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe define '" + def
                                        + "' in 'cpp_headers.defines'");
                        return false;
                    }
                }
            } else if (key == "link_libs") {
                if (!parseTomlStringArray(val, entry.linkLibs)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'cpp_headers.link_libs'");
                    return false;
                }
                for (const auto& lib : entry.linkLibs) {
                    if (!isSafeFfiIdentifier(lib)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe library name '" + lib
                                        + "' in 'cpp_headers.link_libs'");
                        return false;
                    }
                }
            }
        } else if (section == Section::Codegen) {
            auto& entry = out.codegen.back();
            if (key == "tool") {
                if (!parseTomlString(val, entry.tool) || !isSafeCodegenTool(entry.tool)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": invalid or unsafe tool path for 'codegen.tool'");
                    return false;
                }
            } else if (key == "inputs") {
                if (!parseTomlStringArray(val, entry.inputs) || entry.inputs.empty()) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected non-empty string array for 'codegen.inputs'");
                    return false;
                }
                for (const auto& inp : entry.inputs) {
                    if (!isSafeCodegenGlob(inp)) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe input pattern '" + inp
                                        + "' in 'codegen.inputs'");
                        return false;
                    }
                }
            } else if (key == "outputs") {
                if (!parseTomlStringArray(val, entry.outputs) || entry.outputs.empty()) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected non-empty string array for 'codegen.outputs'");
                    return false;
                }
                for (const auto& outp : entry.outputs) {
                    if (!isSafeRelativePath(outp) || outp.find('*') != std::string::npos
                        || outp.find('?') != std::string::npos) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine) + ": unsafe output path '" + outp
                                        + "' in 'codegen.outputs'");
                        return false;
                    }
                }
            } else if (key == "args") {
                if (!parseTomlStringArray(val, entry.args)) {
                    diags.error("E_MANIFEST_PARSE", Span{},
                                path.string() + ":" + std::to_string(errLine)
                                    + ": expected string array for 'codegen.args'");
                    return false;
                }
                for (const auto& a : entry.args) {
                    if (a.find('\0') != std::string::npos) {
                        diags.error("E_MANIFEST_PARSE", Span{},
                                    path.string() + ":" + std::to_string(errLine)
                                        + ": NUL byte is not allowed in 'codegen.args'");
                        return false;
                    }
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

    if (!flushDepSubtable()) {
        return false;
    }

    for (size_t i = 0; i < out.codegen.size(); ++i) {
        const auto& cg = out.codegen[i];
        if (cg.tool.empty()) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        path.string() + ": missing required 'tool' in [[codegen]] entry " + std::to_string(i));
            return false;
        }
        if (cg.inputs.empty()) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        path.string() + ": missing required 'inputs' in [[codegen]] entry " + std::to_string(i));
            return false;
        }
        if (cg.outputs.empty()) {
            diags.error("E_MANIFEST_PARSE", Span{},
                        path.string() + ": missing required 'outputs' in [[codegen]] entry " + std::to_string(i));
            return false;
        }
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

std::optional<std::filesystem::path> findWorkspaceRoot(const std::filesystem::path& startDir)
{
    std::error_code ec;
    std::filesystem::path seed = startDir;
    if (seed.empty()) {
        seed = std::filesystem::current_path(ec);
        if (ec || seed.empty()) {
            return std::nullopt;
        }
    }
    std::filesystem::path targetDir = std::filesystem::weakly_canonical(seed, ec);
    if (ec || targetDir.empty()) {
        targetDir = seed;
    }
    if (!std::filesystem::is_directory(targetDir, ec)) {
        targetDir = targetDir.parent_path();
    }

    std::filesystem::path cur = targetDir;
    while (!cur.empty()) {
        const auto candidate = cur / "stria.toml";
        if (std::filesystem::is_regular_file(candidate, ec)) {
            Manifest m;
            DiagSink tmpDiags;
            if (loadManifest(candidate, m, tmpDiags) && m.hasWorkspace) {
                if (cur == targetDir) {
                    return candidate;
                }
                for (const auto& mem : m.workspaceMembers) {
                    std::error_code mEc;
                    const auto memCanon = std::filesystem::weakly_canonical(m.rootDir / mem, mEc);
                    if (!mEc && memCanon == targetDir) {
                        return candidate;
                    }
                }
            }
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

bool isValidHexString(std::string_view value, size_t expectedLen)
{
    if (value.size() != expectedLen) {
        return false;
    }
    for (char c : value) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool hasValidUrlAuthority(std::string_view value, size_t schemeLen, bool isFileScheme)
{
    if (value.size() <= schemeLen) {
        return false;
    }
    if (isFileScheme) {
        return value[schemeLen] != '-';
    }
    size_t authEnd = schemeLen;
    while (authEnd < value.size() && value[authEnd] != '/' && value[authEnd] != '?' && value[authEnd] != '#') {
        ++authEnd;
    }
    if (authEnd <= schemeLen) {
        return false;
    }
    size_t hostStart = schemeLen;
    for (size_t i = schemeLen; i < authEnd; ++i) {
        if (value[i] == '@') {
            hostStart = i + 1U;
        }
    }
    if (hostStart >= authEnd || value[hostStart] == '-') {
        return false;
    }
    return true;
}

bool isSafeGitUrl(std::string_view value)
{
    if (value.empty() || value.front() == '-') {
        return false;
    }
    if (value.starts_with("ext::") || value.find("::") != std::string_view::npos) {
        return false;
    }
    size_t schemeLen = 0;
    bool isFile = false;
    if (value.starts_with("https://")) {
        schemeLen = 8U;
    } else if (value.starts_with("http://")) {
        schemeLen = 7U;
    } else if (value.starts_with("ssh://")) {
        schemeLen = 6U;
    } else if (value.starts_with("git://")) {
        schemeLen = 6U;
    } else if (value.starts_with("file://")) {
        schemeLen = 7U;
        isFile = true;
    } else {
        return false;
    }
    if (!hasValidUrlAuthority(value, schemeLen, isFile)) {
        return false;
    }
    for (char c : value) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc <= 0x20U || uc == 0x7FU || c == '"' || c == '\'' || c == '`' || c == ';') {
            return false;
        }
    }
    return true;
}

bool isSafeArchiveUrl(std::string_view value)
{
    if (value.empty() || value.front() == '-') {
        return false;
    }
    size_t schemeLen = 0;
    bool isFile = false;
    if (value.starts_with("https://")) {
        schemeLen = 8U;
    } else if (value.starts_with("http://")) {
        schemeLen = 7U;
    } else if (value.starts_with("file://")) {
        schemeLen = 7U;
        isFile = true;
    } else {
        return false;
    }
    if (!hasValidUrlAuthority(value, schemeLen, isFile)) {
        return false;
    }
    for (char c : value) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc <= 0x20U || uc == 0x7FU || c == '"' || c == '\'' || c == '`' || c == ';') {
            return false;
        }
    }
    return true;
}

bool isSemverIdentChar(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-';
}

bool parseSemverDotIdents(std::string_view value, size_t start, size_t end, bool disallowNumericLeadingZero)
{
    if (start >= end) {
        return false;
    }
    size_t pos = start;
    while (pos < end) {
        const size_t idStart = pos;
        bool allDigits = true;
        while (pos < end && value[pos] != '.') {
            const char c = value[pos];
            if (!isSemverIdentChar(c)) {
                return false;
            }
            if (c < '0' || c > '9') {
                allDigits = false;
            }
            ++pos;
        }
        const size_t idLen = pos - idStart;
        if (idLen == 0U) {
            return false;
        }
        if (disallowNumericLeadingZero && allDigits && idLen > 1U && value[idStart] == '0') {
            return false;
        }
        if (pos == end) {
            return true;
        }
        ++pos;
        if (pos >= end) {
            return false;
        }
    }
    return false;
}

bool isValidSemver(std::string_view value)
{
    if (value.empty() || value.size() > 128U) {
        return false;
    }
    size_t pos = 0;
    auto parseNumPart = [&]() -> bool {
        if (pos >= value.size() || value[pos] < '0' || value[pos] > '9') {
            return false;
        }
        const size_t start = pos;
        while (pos < value.size() && value[pos] >= '0' && value[pos] <= '9') {
            ++pos;
        }
        if (pos - start > 1U && value[start] == '0') {
            return false;
        }
        return true;
    };
    if (!parseNumPart()) {
        return false;
    }
    if (pos >= value.size() || value[pos++] != '.') {
        return false;
    }
    if (!parseNumPart()) {
        return false;
    }
    if (pos >= value.size() || value[pos++] != '.') {
        return false;
    }
    if (!parseNumPart()) {
        return false;
    }
    if (pos == value.size()) {
        return true;
    }
    if (value[pos] == '-') {
        const size_t preStart = pos + 1U;
        size_t preEnd = preStart;
        while (preEnd < value.size() && value[preEnd] != '+') {
            ++preEnd;
        }
        if (!parseSemverDotIdents(value, preStart, preEnd, true)) {
            return false;
        }
        pos = preEnd;
        if (pos == value.size()) {
            return true;
        }
    }
    if (value[pos] == '+') {
        return parseSemverDotIdents(value, pos + 1U, value.size(), false);
    }
    return false;
}

bool isSafeFfiIdentifier(std::string_view value)
{
    if (value.empty() || value.front() == '-') {
        return false;
    }
    for (char c : value) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
            || c == '-' || c == '.' || c == '+';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool isSafeDefineString(std::string_view value)
{
    if (value.empty()) {
        return false;
    }
    const size_t eq = value.find('=');
    const std::string_view name = (eq == std::string_view::npos) ? value : value.substr(0, eq);
    if (name.empty()) {
        return false;
    }
    const char first = name.front();
    if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_')) {
        return false;
    }
    for (char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        if (!ok) {
            return false;
        }
    }
    if (eq != std::string_view::npos) {
        const std::string_view rhs = value.substr(eq + 1);
        for (char c : rhs) {
            const unsigned char uc = static_cast<unsigned char>(c);
            if (uc < 0x20 || uc == 0x7f || c == ';' || c == '|' || c == '&' || c == '$' || c == '`' || c == '<'
                || c == '>') {
                return false;
            }
        }
    }
    return true;
}

bool isSafeCppStd(std::string_view value)
{
    if (!(value.starts_with("c++") || value.starts_with("gnu++")) || value.size() < 5 || value.size() > 16) {
        return false;
    }
    for (char c : value) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool hasTraversalSegment(std::string_view value)
{
    size_t pos = 0;
    while (pos <= value.size()) {
        size_t sep = value.find_first_of("/\\", pos);
        const std::string_view seg = (sep == std::string_view::npos) ? value.substr(pos) : value.substr(pos, sep - pos);
        if (seg == "..") {
            return true;
        }
        if (sep == std::string_view::npos) {
            break;
        }
        pos = sep + 1;
    }
    return false;
}

bool hasUnsafePathChars(std::string_view value)
{
    for (char c : value) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20 || uc == 0x7f || c == ';' || c == '|' || c == '&' || c == '$' || c == '`' || c == '"' || c == '\''
            || c == '<' || c == '>' || c == '\\') {
            return true;
        }
    }
    return false;
}

bool isSafeRelativePath(std::string_view value)
{
    if (value.empty() || value.front() == '-' || value.front() == '/' || value.front() == '\\') {
        return false;
    }
    if (value.size() >= 2U && value[1] == ':') {
        return false;
    }
    if (hasUnsafePathChars(value) || hasTraversalSegment(value)) {
        return false;
    }
    return true;
}

bool isValidGitSubdir(std::string_view value)
{
    if (value.empty() || value.front() == '-' || value.front() == '/' || value.back() == '/') {
        return false;
    }
    if (value.size() >= 2U && value[1] == ':') {
        return false;
    }
    if (hasUnsafePathChars(value)) {
        return false;
    }
    for (char c : value) {
        if (static_cast<unsigned char>(c) <= 0x20U) {
            return false;
        }
    }
    size_t pos = 0;
    while (pos <= value.size()) {
        const size_t slash = value.find('/', pos);
        const std::string_view seg =
            (slash == std::string_view::npos) ? value.substr(pos) : value.substr(pos, slash - pos);
        if (seg.empty() || seg == "." || seg == "..") {
            return false;
        }
        if (slash == std::string_view::npos) {
            break;
        }
        pos = slash + 1U;
    }
    return true;
}

bool isSafeSystemPath(std::string_view value)
{
    if (value.empty() || value.front() == '-') {
        return false;
    }
    if (hasUnsafePathChars(value) || hasTraversalSegment(value)) {
        return false;
    }
    return true;
}

bool isSafeHeaderIncludePath(std::string_view value)
{
    if (value.empty() || value.front() == '-') {
        return false;
    }
    if (hasUnsafePathChars(value) || hasTraversalSegment(value)) {
        return false;
    }
    return true;
}

bool isSafeCodegenTool(std::string_view value)
{
    if (value.empty() || value.front() == '-' || value.front() == '/' || value.front() == '\\') {
        return false;
    }
    if (value.size() >= 2U && value[1] == ':') {
        return false;
    }
    if (hasUnsafePathChars(value) || hasTraversalSegment(value)) {
        return false;
    }
    for (char c : value) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc <= 0x20U || c == '*' || c == '?' || c == '[' || c == ']' || c == '!' || c == '#' || c == '~' || c == '{'
            || c == '}' || c == '(' || c == ')') {
            return false;
        }
    }
    if (value == "." || value == "..") {
        return false;
    }
    return true;
}

bool isSafeCodegenGlob(std::string_view value)
{
    if (value.empty() || value.front() == '-' || value.front() == '/' || value.front() == '\\') {
        return false;
    }
    if (value.size() >= 2U && value[1] == ':') {
        return false;
    }
    if (hasUnsafePathChars(value) || hasTraversalSegment(value)) {
        return false;
    }
    return true;
}

namespace {

bool matchWildcardSegment(std::string_view pat, std::string_view str)
{
    size_t pi = 0;
    size_t si = 0;
    size_t starPi = std::string_view::npos;
    size_t starSi = 0;
    while (si < str.size()) {
        if (pi < pat.size() && (pat[pi] == '?' || pat[pi] == str[si])) {
            ++pi;
            ++si;
        } else if (pi < pat.size() && pat[pi] == '*') {
            starPi = pi++;
            starSi = si;
        } else if (starPi != std::string_view::npos) {
            pi = starPi + 1U;
            si = ++starSi;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && pat[pi] == '*') {
        ++pi;
    }
    return pi == pat.size();
}

std::vector<std::string_view> splitPathSegs(std::string_view s)
{
    std::vector<std::string_view> segs;
    size_t pos = 0;
    while (pos <= s.size()) {
        const size_t sep = s.find('/', pos);
        const std::string_view seg = (sep == std::string_view::npos) ? s.substr(pos) : s.substr(pos, sep - pos);
        if (!seg.empty() && seg != ".") {
            if (!(seg == "**" && !segs.empty() && segs.back() == "**")) {
                segs.push_back(seg);
            }
        }
        if (sep == std::string_view::npos) {
            break;
        }
        pos = sep + 1U;
    }
    return segs;
}

bool matchGlobPathSegs(const std::vector<std::string_view>& patSegs, const std::vector<std::string_view>& pathSegs)
{
    size_t pi = 0;
    size_t si = 0;
    size_t starPi = std::string_view::npos;
    size_t starSi = 0;
    while (si < pathSegs.size()) {
        if (pi < patSegs.size() && patSegs[pi] == "**") {
            starPi = pi++;
            starSi = si;
        } else if (pi < patSegs.size() && matchWildcardSegment(patSegs[pi], pathSegs[si])) {
            ++pi;
            ++si;
        } else if (starPi != std::string_view::npos) {
            pi = starPi + 1U;
            si = ++starSi;
        } else {
            return false;
        }
    }
    while (pi < patSegs.size() && patSegs[pi] == "**") {
        ++pi;
    }
    return pi == patSegs.size();
}

bool matchFileGlob(std::string_view pattern, std::string_view relPath)
{
    return matchGlobPathSegs(splitPathSegs(pattern), splitPathSegs(relPath));
}

bool getFileMtimeNs(const std::filesystem::path& p, int64_t& outNs)
{
#ifndef _WIN32
    struct stat st{};
    if (::stat(p.c_str(), &st) != 0) {
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        return false;
    }
#if defined(__APPLE__)
    outNs = static_cast<int64_t>(st.st_mtimespec.tv_sec) * 1000000000LL + static_cast<int64_t>(st.st_mtimespec.tv_nsec);
#else
    outNs = static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000LL + static_cast<int64_t>(st.st_mtim.tv_nsec);
#endif
    return true;
#else
    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec)) {
        return false;
    }
    const auto ft = std::filesystem::last_write_time(p, ec);
    if (ec) {
        return false;
    }
    outNs = std::chrono::duration_cast<std::chrono::nanoseconds>(ft.time_since_epoch()).count();
    return true;
#endif
}

#ifndef _WIN32
bool createCloexecPipe(int fds[2])
{
#if defined(__linux__) || defined(__FreeBSD__)
    return ::pipe2(fds, O_CLOEXEC) == 0;
#else
    if (::pipe(fds) != 0) {
        return false;
    }
    if (::fcntl(fds[0], F_SETFD, FD_CLOEXEC) != 0 || ::fcntl(fds[1], F_SETFD, FD_CLOEXEC) != 0) {
        ::close(fds[0]);
        ::close(fds[1]);
        return false;
    }
    return true;
#endif
}
#endif

struct CodegenSpawnResult
{
    bool spawned = false;
    bool toolNotFound = false;
    int exitCode = -1;
    int termSignal = 0;
    std::string output;
};

CodegenSpawnResult spawnCodegenProcess(const std::string& toolExec, const std::vector<std::string>& args,
                                       const std::filesystem::path& workDir)
{
    CodegenSpawnResult res;
#ifndef _WIN32
    int pipeFds[2] = {-1, -1};
    int errFds[2] = {-1, -1};
    if (!createCloexecPipe(pipeFds)) {
        res.output = "failed to create output pipe";
        return res;
    }
    if (!createCloexecPipe(errFds)) {
        ::close(pipeFds[0]);
        ::close(pipeFds[1]);
        res.output = "failed to create exec error pipe";
        return res;
    }

    // Build argv before fork() so the child calls only async-signal-safe functions.
    std::vector<char*> argv;
    argv.reserve(args.size() + 2U);
    argv.push_back(const_cast<char*>(toolExec.c_str()));
    for (const auto& a : args) {
        argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);
    const std::string workDirStr = workDir.string();

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(pipeFds[0]);
        ::close(pipeFds[1]);
        ::close(errFds[0]);
        ::close(errFds[1]);
        res.output = "fork failed";
        return res;
    }
    if (pid == 0) {
        ::close(pipeFds[0]);
        ::close(errFds[0]);
        (void)::dup2(pipeFds[1], STDOUT_FILENO);
        (void)::dup2(pipeFds[1], STDERR_FILENO);
        ::close(pipeFds[1]);
        if (!workDirStr.empty() && ::chdir(workDirStr.c_str()) != 0) {
            const int err = errno;
            (void)::write(errFds[1], &err, sizeof(err));
            ::_exit(126);
        }
        ::execvp(toolExec.c_str(), argv.data());
        const int err = errno;
        (void)::write(errFds[1], &err, sizeof(err));
        ::_exit(err == ENOENT ? 127 : 126);
    }
    ::close(pipeFds[1]);
    ::close(errFds[1]);
    std::string captured;
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(pipeFds[0], buf, sizeof(buf));
        if (n > 0) {
            if (captured.size() < 65536U) {
                captured.append(buf, std::min<size_t>(static_cast<size_t>(n), 65536U - captured.size()));
            }
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    ::close(pipeFds[0]);
    int execErr = 0;
    ssize_t errRead = 0;
    do {
        errRead = ::read(errFds[0], &execErr, sizeof(execErr));
    } while (errRead < 0 && errno == EINTR);
    ::close(errFds[0]);
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) { }
    if (errRead == static_cast<ssize_t>(sizeof(execErr)) && execErr != 0) {
        res.spawned = false;
        res.toolNotFound = (execErr == ENOENT);
        res.output = std::strerror(execErr);
        return res;
    }
    res.spawned = true;
    res.output = std::move(captured);
    if (WIFEXITED(status)) {
        res.exitCode = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res.termSignal = WTERMSIG(status);
        res.exitCode = 128 + res.termSignal;
    }
    return res;
#else
    (void)toolExec;
    (void)args;
    (void)workDir;
    res.output = "codegen hooks are not implemented on this host";
    return res;
#endif
}

} // namespace

bool runManifestCodegen(const Manifest& manifest, DiagSink& diags)
{
    if (manifest.codegen.empty()) {
        return true;
    }

    int64_t manifestMtimeNs = 0;
    (void)getFileMtimeNs(manifest.manifestPath, manifestMtimeNs);

    for (const auto& entry : manifest.codegen) {
        int64_t maxInputNs = manifestMtimeNs;

        // Include the mtime of a project-relative tool and enforce root containment.
        std::string toolExec = entry.tool;
        if (entry.tool.find('/') != std::string::npos) {
            const auto toolPath = manifest.rootDir / entry.tool;
            if (!pathIsStrictlyInside(toolPath, manifest.rootDir)) {
                diags.error("E_CODEGEN_TOOL", Span{}, "codegen tool '" + entry.tool + "' escapes project root");
                return false;
            }
            int64_t toolNs = 0;
            if (!getFileMtimeNs(toolPath, toolNs)) {
                diags.error("E_CODEGEN_TOOL", Span{},
                            "codegen tool '" + entry.tool + "' not found at '" + toolPath.string() + "'");
                return false;
            }
            maxInputNs = std::max(maxInputNs, toolNs);
            std::error_code absEc;
            const auto absTool = std::filesystem::absolute(toolPath, absEc);
            toolExec = absEc ? toolPath.string() : absTool.string();
        }

        // Expand input paths and globs relative to manifest.rootDir.
        for (const auto& pat : entry.inputs) {
            const bool isGlob = (pat.find('*') != std::string::npos || pat.find('?') != std::string::npos);
            if (!isGlob) {
                const auto inpPath = manifest.rootDir / pat;
                if (!pathIsStrictlyInside(inpPath, manifest.rootDir)) {
                    diags.error("E_CODEGEN_INPUT", Span{}, "codegen input '" + pat + "' escapes project root");
                    return false;
                }
                int64_t inNs = 0;
                if (!getFileMtimeNs(inpPath, inNs)) {
                    diags.error("E_CODEGEN_INPUT", Span{},
                                "codegen input '" + pat + "' not found for tool '" + entry.tool + "'");
                    return false;
                }
                maxInputNs = std::max(maxInputNs, inNs);
            } else {
                const bool patAllowsBuild = (pat.starts_with("build/") || pat.starts_with("build-"));
                std::error_code ec;
                std::vector<std::filesystem::path> matched;
                for (auto it = std::filesystem::recursive_directory_iterator(
                         manifest.rootDir, std::filesystem::directory_options::skip_permission_denied, ec);
                     !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
                    const auto name = it->path().filename().string();
                    if (it->is_symlink(ec)) {
                        it.disable_recursion_pending();
                        continue;
                    }
                    if (it->is_directory(ec)) {
                        const bool skipBuild = !patAllowsBuild && (name == "build" || name.starts_with("build-"));
                        if (it.depth() >= 63 || name == ".git" || name == ".stria-cache" || skipBuild) {
                            it.disable_recursion_pending();
                        }
                        continue;
                    }
                    if (!it->is_regular_file(ec)) {
                        continue;
                    }
                    const auto rel = std::filesystem::relative(it->path(), manifest.rootDir, ec).generic_string();
                    if (!ec && matchFileGlob(pat, rel) && pathIsStrictlyInside(it->path(), manifest.rootDir)) {
                        matched.push_back(it->path());
                    }
                }
                std::sort(matched.begin(), matched.end());
                for (const auto& mp : matched) {
                    int64_t inNs = 0;
                    if (getFileMtimeNs(mp, inNs)) {
                        maxInputNs = std::max(maxInputNs, inNs);
                    }
                }
            }
        }

        // Enforce root containment on every declared output before stating or creating directories.
        for (const auto& outRel : entry.outputs) {
            const auto outPath = manifest.rootDir / outRel;
            if (!pathIsStrictlyInside(outPath, manifest.rootDir)) {
                diags.error("E_CODEGEN_OUTPUT", Span{}, "codegen output '" + outRel + "' escapes project root");
                return false;
            }
        }

        // Skip codegen if every output exists and is at least as new as every input.
        bool allOutputsExist = true;
        int64_t minOutputNs = std::numeric_limits<int64_t>::max();
        for (const auto& outRel : entry.outputs) {
            const auto outPath = manifest.rootDir / outRel;
            int64_t outNs = 0;
            if (!getFileMtimeNs(outPath, outNs)) {
                allOutputsExist = false;
                break;
            }
            minOutputNs = std::min(minOutputNs, outNs);
        }
        if (allOutputsExist && minOutputNs >= maxInputNs) {
            continue;
        }

        // Create missing parent directories for declared outputs.
        for (const auto& outRel : entry.outputs) {
            const auto outPath = manifest.rootDir / outRel;
            const auto parent = outPath.parent_path();
            if (!parent.empty()) {
                std::error_code mkEc;
                std::filesystem::create_directories(parent, mkEc);
            }
        }

        const CodegenSpawnResult spawnRes = spawnCodegenProcess(toolExec, entry.args, manifest.rootDir);
        if (!spawnRes.spawned) {
            if (spawnRes.toolNotFound) {
                diags.error("E_CODEGEN_TOOL", Span{}, "codegen tool '" + entry.tool + "' not found in PATH");
            } else {
                diags.error("E_CODEGEN_FAILED", Span{},
                            "failed to spawn codegen tool '" + entry.tool + "': " + spawnRes.output);
            }
            return false;
        }
        if (spawnRes.termSignal != 0) {
            std::string msg =
                "codegen tool '" + entry.tool + "' terminated by signal " + std::to_string(spawnRes.termSignal);
            if (!spawnRes.output.empty()) {
                msg += ":\n" + spawnRes.output;
            }
            diags.error("E_CODEGEN_FAILED", Span{}, msg);
            return false;
        }
        if (spawnRes.exitCode != 0) {
            std::string msg = "codegen tool '" + entry.tool + "' exited with code " + std::to_string(spawnRes.exitCode);
            if (!spawnRes.output.empty()) {
                msg += ":\n" + spawnRes.output;
            }
            diags.error("E_CODEGEN_FAILED", Span{}, msg);
            return false;
        }

        // Verify that the codegen tool created every declared output.
        for (const auto& outRel : entry.outputs) {
            const auto outPath = manifest.rootDir / outRel;
            int64_t outNs = 0;
            if (!getFileMtimeNs(outPath, outNs)) {
                diags.error("E_CODEGEN_OUTPUT", Span{},
                            "codegen tool '" + entry.tool + "' did not produce declared output '" + outRel + "'");
                return false;
            }
        }
    }
    return true;
}

} // namespace Stria
