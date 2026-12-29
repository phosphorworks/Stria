// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Lockfile.h"

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <random>
#include <sstream>
#include <system_error>
#include <unordered_set>

namespace Stria {

Sha256::Sha256()
{
    reset();
}

void Sha256::reset()
{
    m_state = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU, 0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    m_bitCount = 0;
    m_bufLen = 0;
}

void Sha256::update(const uint8_t* data, size_t len)
{
    if (len == 0U || data == nullptr) {
        return;
    }
    size_t pos = 0;
    if (m_bufLen > 0) {
        const size_t take = std::min(len, m_buf.size() - m_bufLen);
        std::memcpy(m_buf.data() + m_bufLen, data, take);
        m_bufLen += take;
        m_bitCount += static_cast<uint64_t>(take) * 8ULL;
        pos += take;
        if (m_bufLen == m_buf.size()) {
            transform(m_buf.data());
            m_bufLen = 0;
        }
    }
    while (pos + 64U <= len) {
        transform(data + pos);
        m_bitCount += 512ULL;
        pos += 64U;
    }
    if (pos < len) {
        const size_t rem = len - pos;
        std::memcpy(m_buf.data(), data + pos, rem);
        m_bufLen = rem;
        m_bitCount += static_cast<uint64_t>(rem) * 8ULL;
    }
}

void Sha256::update(std::string_view sv)
{
    if (!sv.empty()) {
        update(reinterpret_cast<const uint8_t*>(sv.data()), sv.size());
    }
}

void Sha256::updateU64(uint64_t v)
{
    uint8_t bytes[8];
    for (int i = 7; i >= 0; --i) {
        bytes[i] = static_cast<uint8_t>(v & 0xFFU);
        v >>= 8U;
    }
    update(bytes, sizeof(bytes));
}

std::string Sha256::finalHex()
{
    uint8_t pad[64] = {};
    pad[0] = 0x80U;
    const size_t padLen = (m_bufLen < 56U) ? (56U - m_bufLen) : (120U - m_bufLen);
    const uint64_t totalBits = m_bitCount;
    update(pad, padLen);
    uint8_t lenBytes[8];
    for (int i = 0; i < 8; ++i) {
        lenBytes[i] = static_cast<uint8_t>((totalBits >> static_cast<unsigned>(56 - i * 8)) & 0xFFU);
    }
    update(lenBytes, sizeof(lenBytes));

    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (size_t i = 0; i < 8U; ++i) {
        const uint32_t w = m_state[i];
        for (size_t nib = 0; nib < 8U; ++nib) {
            const unsigned shift = static_cast<unsigned>(28U - nib * 4U);
            out[i * 8U + nib] = kHex[(w >> shift) & 0xFU];
        }
    }
    return out;
}

void Sha256::transform(const uint8_t block[64])
{
    static constexpr std::array<uint32_t, 64> k = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
    };

    std::array<uint32_t, 64> w{};
    for (size_t i = 0; i < 16U; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4U]) << 24U) | (static_cast<uint32_t>(block[i * 4U + 1U]) << 16U)
            | (static_cast<uint32_t>(block[i * 4U + 2U]) << 8U) | static_cast<uint32_t>(block[i * 4U + 3U]);
    }
    for (size_t i = 16U; i < 64U; ++i) {
        const uint32_t s0 = rotr(w[i - 15U], 7U) ^ rotr(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
        const uint32_t s1 = rotr(w[i - 2U], 17U) ^ rotr(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = m_state[0];
    uint32_t b = m_state[1];
    uint32_t c = m_state[2];
    uint32_t d = m_state[3];
    uint32_t e = m_state[4];
    uint32_t f = m_state[5];
    uint32_t g = m_state[6];
    uint32_t h = m_state[7];

    for (size_t i = 0; i < 64U; ++i) {
        const uint32_t s1 = rotr(e, 6U) ^ rotr(e, 11U) ^ rotr(e, 25U);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t temp1 = h + s1 + ch + k[i] + w[i];
        const uint32_t s0 = rotr(a, 2U) ^ rotr(a, 13U) ^ rotr(a, 22U);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    m_state[0] += a;
    m_state[1] += b;
    m_state[2] += c;
    m_state[3] += d;
    m_state[4] += e;
    m_state[5] += f;
    m_state[6] += g;
    m_state[7] += h;
}

namespace LockfileDetail {

std::string_view trimView(std::string_view s)
{
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())) != 0) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())) != 0) {
        s.remove_suffix(1);
    }
    return s;
}

std::string stripTomlComment(std::string_view line)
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

void appendUtf8(std::string& out, uint32_t cp)
{
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | ((cp >> 6U) & 0x1FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | ((cp >> 12U) & 0x0FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

bool parseHex4(std::string_view s, size_t pos, uint32_t& out)
{
    if (pos + 4U > s.size()) {
        return false;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < 4U; ++i) {
        const char c = s[pos + i];
        uint32_t d = 0;
        if (c >= '0' && c <= '9') {
            d = static_cast<uint32_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            d = static_cast<uint32_t>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            d = static_cast<uint32_t>(c - 'A' + 10);
        } else {
            return false;
        }
        v = (v << 4U) | d;
    }
    out = v;
    return true;
}

bool parseTomlString(std::string_view s, std::string& out)
{
    s = trimView(s);
    if (s.size() < 2U || s.front() != '"' || s.back() != '"') {
        return false;
    }
    out.clear();
    out.reserve(s.size() - 2U);
    for (size_t i = 1U; i + 1U < s.size(); ++i) {
        const unsigned char uc = static_cast<unsigned char>(s[i]);
        if (uc < 0x20U || uc == 0x7FU) {
            return false;
        }
        const char c = s[i];
        if (c == '\\') {
            if (i + 2U >= s.size()) {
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
            case 'u': {
                if (i + 5U >= s.size()) {
                    return false;
                }
                uint32_t cp = 0;
                if (!parseHex4(s, i + 1U, cp) || (cp >= 0xD800U && cp <= 0xDFFFU)) {
                    return false;
                }
                appendUtf8(out, cp);
                i += 4U;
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

std::string escapeTomlString(std::string_view text)
{
    std::string out;
    out.reserve(text.size() + 2U);
    out.push_back('"');
    for (char c : text) {
        const unsigned char uc = static_cast<unsigned char>(c);
        switch (c) {
        case '\\':
            out += "\\\\";
            break;
        case '"':
            out += "\\\"";
            break;
        case '\b':
            out += "\\b";
            break;
        case '\f':
            out += "\\f";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            if (uc < 0x20U || uc == 0x7FU) {
                char esc[8];
                std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(uc));
                out += esc;
            } else {
                out.push_back(c);
            }
            break;
        }
    }
    out.push_back('"');
    return out;
}

bool isValidSha256Digest(std::string_view digest)
{
    constexpr std::string_view kPrefix = "sha256:";
    if (digest.size() != kPrefix.size() + 64U || !digest.starts_with(kPrefix)) {
        return false;
    }
    for (size_t i = kPrefix.size(); i < digest.size(); ++i) {
        const char c = digest[i];
        const bool isLowerHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!isLowerHex) {
            return false;
        }
    }
    return true;
}

std::filesystem::path canonicalOrSelf(const std::filesystem::path& p)
{
    std::error_code ec;
    const auto canon = std::filesystem::weakly_canonical(p, ec);
    return ec ? p : canon;
}

std::expected<std::string, LockError> readBytes(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return std::unexpected(LockError{"E_LOCK_IO", "failed to open '" + path.string() + "'"});
    }
    std::ostringstream oss;
    oss << in.rdbuf();
    if (in.bad()) {
        return std::unexpected(LockError{"E_LOCK_IO", "failed to read '" + path.string() + "'"});
    }
    return oss.str();
}

bool shouldSkipDirName(const std::filesystem::path& name)
{
    return name == ".git" || name == ".stria-cache";
}

std::string formatSourceSpec(const std::filesystem::path& rootDir, const std::filesystem::path& depPath)
{
    std::error_code ec;
    const auto rel = std::filesystem::relative(depPath, rootDir, ec);
    if (!ec && !rel.empty()) {
        return "path:" + rel.lexically_normal().generic_string();
    }
    return "path:" + depPath.lexically_normal().generic_string();
}

struct ResolvedDep
{
    std::string name;
    std::filesystem::path dir;
    std::string source;
    std::string subdir;
    bool overridden = false;
    bool registryPrefixMatch = false;
};

struct GitRepoContext
{
    bool active = false;
    bool vendored = false;
    std::string gitUrl;
    std::string rev;
    std::string subdir;
    std::filesystem::path repoRoot;
};

bool containsSymlinkRec(const std::filesystem::path& dir, int depth, bool skipGit = false)
{
    static constexpr int kMaxDepth = 64;
    if (depth >= kMaxDepth) {
        return true;
    }
    std::error_code ec;
    std::filesystem::directory_iterator it(dir, ec);
    if (ec) {
        return true;
    }
    const std::filesystem::directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec) {
            return true;
        }
        const auto& p = it->path();
        std::error_code stEc;
        const auto st = std::filesystem::symlink_status(p, stEc);
        if (stEc || std::filesystem::is_symlink(st)) {
            return true;
        }
        if (std::filesystem::is_directory(st)) {
            if (skipGit && p.filename() == ".git") {
                continue;
            }
            if (containsSymlinkRec(p, depth + 1, skipGit)) {
                return true;
            }
        }
    }
    return false;
}

bool pathIsStrictlyInsideCanonical(const std::filesystem::path& child, const std::filesystem::path& root)
{
    std::error_code rootEc;
    const auto canonRoot = std::filesystem::canonical(root, rootEc);
    if (rootEc) {
        return false;
    }
    std::error_code childEc;
    const auto canonChild = std::filesystem::canonical(child, childEc);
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

std::expected<std::filesystem::path, LockError> resolveGitSubdirSafe(const std::filesystem::path& repoRoot,
                                                                     std::string_view subdir, std::string_view alias)
{
    if (!isValidGitSubdir(subdir)) {
        return std::unexpected(LockError{"E_PKG_GIT_UNSAFE",
                                         "invalid 'subdir' '" + std::string(subdir) + "' for git dependency '"
                                             + std::string(alias) + "'"});
    }
    std::error_code rootEc;
    const auto rootSt = std::filesystem::symlink_status(repoRoot, rootEc);
    if (rootEc || std::filesystem::is_symlink(rootSt) || !std::filesystem::is_directory(rootSt)) {
        return std::unexpected(
            LockError{"E_LOCK_DEP_MISSING",
                      "git repository cache directory does not exist for dependency '" + std::string(alias) + "'"});
    }

    std::filesystem::path cur = repoRoot;
    size_t pos = 0;
    while (pos <= subdir.size()) {
        const size_t slash = subdir.find('/', pos);
        const std::string_view seg =
            (slash == std::string_view::npos) ? subdir.substr(pos) : subdir.substr(pos, slash - pos);
        cur /= std::string(seg);
        std::error_code stEc;
        const auto st = std::filesystem::symlink_status(cur, stEc);
        if (stEc) {
            return std::unexpected(LockError{"E_PKG_GIT_SUBDIR",
                                             "git dependency '" + std::string(alias) + "' subdirectory '"
                                                 + std::string(subdir) + "' does not exist"});
        }
        if (std::filesystem::is_symlink(st)) {
            return std::unexpected(LockError{"E_PKG_GIT_UNSAFE",
                                             "git dependency '" + std::string(alias) + "' subdirectory '"
                                                 + std::string(subdir) + "' traverses a symbolic link"});
        }
        if (!std::filesystem::is_directory(st)) {
            return std::unexpected(LockError{"E_PKG_GIT_SUBDIR",
                                             "git dependency '" + std::string(alias) + "' subdirectory '"
                                                 + std::string(subdir) + "' is not a directory"});
        }
        if (slash == std::string_view::npos) {
            break;
        }
        pos = slash + 1U;
    }

    if (!pathIsStrictlyInsideCanonical(cur, repoRoot)) {
        return std::unexpected(LockError{"E_PKG_GIT_UNSAFE",
                                         "git dependency '" + std::string(alias) + "' subdirectory '"
                                             + std::string(subdir) + "' escapes repository root"});
    }
    if (containsSymlinkRec(cur, 0)) {
        return std::unexpected(LockError{"E_PKG_GIT_UNSAFE",
                                         "git dependency '" + std::string(alias) + "' subdirectory '"
                                             + std::string(subdir) + "' contains forbidden symbolic links"});
    }

    const auto mfPath = cur / "stria.toml";
    std::error_code mfEc;
    const auto mfSt = std::filesystem::symlink_status(mfPath, mfEc);
    if (mfEc) {
        return std::unexpected(LockError{"E_PKG_GIT_SUBDIR",
                                         "git dependency '" + std::string(alias) + "' subdirectory '"
                                             + std::string(subdir) + "' is missing stria.toml"});
    }
    if (std::filesystem::is_symlink(mfSt)) {
        return std::unexpected(
            LockError{"E_PKG_GIT_UNSAFE", "git dependency '" + std::string(alias) + "' stria.toml is a symbolic link"});
    }
    if (!std::filesystem::is_regular_file(mfSt)) {
        return std::unexpected(LockError{"E_PKG_GIT_SUBDIR",
                                         "git dependency '" + std::string(alias) + "' subdirectory '"
                                             + std::string(subdir) + "' is missing stria.toml"});
    }

    std::error_code canonEc;
    const auto canonDir = std::filesystem::canonical(cur, canonEc);
    if (canonEc) {
        return std::unexpected(LockError{"E_PKG_GIT_UNSAFE",
                                         "failed to canonicalize subdirectory '" + std::string(subdir)
                                             + "' for git dependency '" + std::string(alias) + "'"});
    }
    return canonDir;
}

std::optional<std::string> resolveIntraRepoSubdir(std::string_view parentSubdir, std::string_view rawPath)
{
    if (rawPath.empty() || rawPath.front() == '/' || rawPath.front() == '\\') {
        return std::nullopt;
    }
    if (rawPath.size() >= 2U && rawPath[1] == ':') {
        return std::nullopt;
    }
    for (char c : rawPath) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20U || uc == 0x7FU || c == '\\') {
            return std::nullopt;
        }
    }

    std::vector<std::string> segs;
    if (!parentSubdir.empty()) {
        size_t p = 0;
        while (p <= parentSubdir.size()) {
            const size_t slash = parentSubdir.find('/', p);
            const std::string_view seg =
                (slash == std::string_view::npos) ? parentSubdir.substr(p) : parentSubdir.substr(p, slash - p);
            if (!seg.empty()) {
                segs.emplace_back(seg);
            }
            if (slash == std::string_view::npos) {
                break;
            }
            p = slash + 1U;
        }
    }

    size_t pos = 0;
    while (pos <= rawPath.size()) {
        const size_t slash = rawPath.find('/', pos);
        const std::string_view seg =
            (slash == std::string_view::npos) ? rawPath.substr(pos) : rawPath.substr(pos, slash - pos);
        if (seg == "..") {
            if (segs.empty()) {
                return std::nullopt;
            }
            segs.pop_back();
        } else if (!seg.empty() && seg != ".") {
            segs.emplace_back(seg);
        }
        if (slash == std::string_view::npos) {
            break;
        }
        pos = slash + 1U;
    }

    std::string joined;
    for (size_t i = 0; i < segs.size(); ++i) {
        if (i > 0U) {
            joined.push_back('/');
        }
        joined.append(segs[i]);
    }
    if (!joined.empty() && !isValidGitSubdir(joined)) {
        return std::nullopt;
    }
    return joined;
}

std::optional<std::filesystem::path> findCachedGitRepoDir(std::string_view gitUrl, std::string_view rev)
{
    if (!isSafeGitUrl(gitUrl) || !isValidHexString(rev, 40U)) {
        return std::nullopt;
    }
    const auto cacheRoot = resolvePackageCacheRoot();
    if (cacheRoot.empty()) {
        return std::nullopt;
    }
    const auto cand = cacheRoot / "git" / gitRepoCacheKey(gitUrl, rev);
    std::error_code ec;
    const auto st = std::filesystem::symlink_status(cand, ec);
    if (!ec && !std::filesystem::is_symlink(st) && std::filesystem::is_directory(st)) {
        return canonicalOrSelf(cand);
    }
    return std::nullopt;
}

std::optional<std::filesystem::path> checkSafeVendoredCandidate(const std::filesystem::path& rootDir,
                                                                const std::filesystem::path& baseDir,
                                                                std::string_view alias)
{
    if (!isValidPackageName(alias)) {
        return std::nullopt;
    }
    std::error_code rootEc;
    const auto canonRoot = std::filesystem::weakly_canonical(rootDir, rootEc);
    if (rootEc) {
        return std::nullopt;
    }
    std::string rootStr = canonRoot.generic_string();
    while (rootStr.size() > 1U && rootStr.back() == '/') {
        rootStr.pop_back();
    }
    auto isStrictlyUnderRoot = [&](const std::filesystem::path& p) -> std::optional<std::filesystem::path> {
        std::error_code ec;
        const auto canonP = std::filesystem::weakly_canonical(p, ec);
        if (ec) {
            return std::nullopt;
        }
        std::string pStr = canonP.generic_string();
        while (pStr.size() > 1U && pStr.back() == '/') {
            pStr.pop_back();
        }
        if (pStr == rootStr) {
            return std::nullopt;
        }
        const bool inside = (rootStr == "/")
            ? (pStr.size() > 1U && pStr.front() == '/')
            : (pStr.size() > rootStr.size() + 1U && pStr.starts_with(rootStr) && pStr[rootStr.size()] == '/');
        if (!inside) {
            return std::nullopt;
        }
        return canonP;
    };

    std::error_code baseEc;
    const auto baseSt = std::filesystem::symlink_status(baseDir, baseEc);
    if (baseEc || std::filesystem::is_symlink(baseSt) || !std::filesystem::is_directory(baseSt)) {
        return std::nullopt;
    }
    if (!isStrictlyUnderRoot(baseDir).has_value()) {
        return std::nullopt;
    }

    const auto cand = baseDir / std::string(alias);
    std::error_code candEc;
    const auto candSt = std::filesystem::symlink_status(cand, candEc);
    if (candEc || std::filesystem::is_symlink(candSt) || !std::filesystem::is_directory(candSt)) {
        return std::nullopt;
    }
    return isStrictlyUnderRoot(cand);
}

std::optional<std::filesystem::path> findVendoredDepDir(const Manifest& lockRoot, std::string_view alias)
{
    if (lockRoot.hasVendorDir && !lockRoot.vendorDir.empty()) {
        const auto base = lockRoot.rootDir / lockRoot.vendorDir;
        if (auto found = checkSafeVendoredCandidate(lockRoot.rootDir, base, alias); found.has_value()) {
            return found;
        }
    }
    const auto defBase = lockRoot.rootDir / "vendor";
    return checkSafeVendoredCandidate(lockRoot.rootDir, defBase, alias);
}

std::string formatRegistrySourcePrefix(const DependencySpec& dep)
{
    const std::string& pkgName = dep.package.empty() ? dep.alias : dep.package;
    return "registry+" + dep.registry + ":" + pkgName + "@" + dep.version + "+";
}

std::optional<std::filesystem::path> findCachedPkgDirByHex(std::string_view shaHex)
{
    if (shaHex.size() != 64U) {
        return std::nullopt;
    }
    const auto cacheRoot = resolvePackageCacheRoot();
    if (cacheRoot.empty()) {
        return std::nullopt;
    }
    std::error_code ec;
    const auto cand = cacheRoot / std::string(shaHex);
    const auto st = std::filesystem::symlink_status(cand, ec);
    if (!ec && !std::filesystem::is_symlink(st) && std::filesystem::is_directory(st)) {
        return canonicalOrSelf(cand);
    }
    return std::nullopt;
}

std::expected<std::filesystem::path, LockError> validateGitRepoRootSafe(const std::filesystem::path& repoRoot,
                                                                        std::string_view alias)
{
    std::error_code rootEc;
    const auto rootSt = std::filesystem::symlink_status(repoRoot, rootEc);
    if (rootEc) {
        return std::unexpected(
            LockError{"E_LOCK_DEP_MISSING",
                      "git repository cache directory does not exist for dependency '" + std::string(alias) + "'"});
    }
    if (std::filesystem::is_symlink(rootSt)) {
        return std::unexpected(LockError{
            "E_PKG_GIT_UNSAFE", "git dependency '" + std::string(alias) + "' repository root is a symbolic link"});
    }
    if (!std::filesystem::is_directory(rootSt)) {
        return std::unexpected(
            LockError{"E_LOCK_DEP_MISSING",
                      "git repository cache directory does not exist for dependency '" + std::string(alias) + "'"});
    }
    const auto mfPath = repoRoot / "stria.toml";
    std::error_code mfEc;
    const auto mfSt = std::filesystem::symlink_status(mfPath, mfEc);
    if (!mfEc && std::filesystem::is_symlink(mfSt)) {
        return std::unexpected(
            LockError{"E_PKG_GIT_UNSAFE", "git dependency '" + std::string(alias) + "' stria.toml is a symbolic link"});
    }
    if (mfEc || !std::filesystem::is_regular_file(mfSt)) {
        return std::unexpected(LockError{
            "E_PKG_GIT_SUBDIR", "git dependency '" + std::string(alias) + "' repository root is missing stria.toml"});
    }
    if (containsSymlinkRec(repoRoot, 0)) {
        return std::unexpected(
            LockError{"E_PKG_GIT_UNSAFE",
                      "git dependency '" + std::string(alias) + "' repository contains forbidden symbolic links"});
    }
    return canonicalOrSelf(repoRoot);
}

std::expected<Manifest, LockError> resolveEffectiveRootManifest(const Manifest& manifest)
{
    if (manifest.hasWorkspace) {
        return manifest;
    }
    if (const auto wsPath = findWorkspaceRoot(manifest.rootDir); wsPath.has_value()) {
        Manifest wsManifest;
        DiagSink wsDiags;
        if (!loadManifest(*wsPath, wsManifest, wsDiags)) {
            std::string detail = "failed to load workspace manifest '" + wsPath->string() + "'";
            if (!wsDiags.diagnostics().empty()) {
                detail += ": " + wsDiags.diagnostics().front().message;
            }
            return std::unexpected(LockError{"E_LOCK_MANIFEST", std::move(detail)});
        }
        return wsManifest;
    }
    return manifest;
}

std::expected<std::vector<ResolvedDep>, LockError>
collectDependencies(const Manifest& rootManifest,
                    const std::unordered_map<std::string, std::filesystem::path>& depOverrides,
                    const Lockfile* existingLock = nullptr)
{
    auto effRootExp = resolveEffectiveRootManifest(rootManifest);
    if (!effRootExp) {
        return std::unexpected(effRootExp.error());
    }
    const Manifest& lockRoot = *effRootExp;

    std::unordered_map<std::string, const LockPackage*> lockedByName;
    if (existingLock != nullptr) {
        for (const auto& pkg : existingLock->packages) {
            lockedByName.emplace(pkg.name, &pkg);
        }
    }

    struct SeenDepEntry
    {
        std::filesystem::path dir;
        std::string source;
        std::string subdir;
    };

    std::vector<ResolvedDep> collected;
    std::unordered_map<std::string, SeenDepEntry> seenNames;
    std::unordered_set<std::string> visitedDirs;

    auto visitManifest = [&](auto& self, const Manifest& curManifest,
                             const GitRepoContext& gitCtx) -> std::expected<void, LockError> {
        for (const auto& dep : curManifest.deps) {
            std::filesystem::path depDir;
            std::string depSource;
            std::string depSubdir;
            bool isOverridden = false;
            bool isRegPrefix = false;
            GitRepoContext childGitCtx;

            if (const auto ovIt = depOverrides.find(dep.alias); ovIt != depOverrides.end()) {
                depDir = ovIt->second;
                isOverridden = true;
                depSource = formatSourceSpec(lockRoot.rootDir, canonicalOrSelf(depDir));
            } else if (dep.kind == DepKind::Path && gitCtx.active) {
                const auto relSub = resolveIntraRepoSubdir(gitCtx.subdir, dep.rawPath);
                if (!relSub.has_value()) {
                    return std::unexpected(LockError{"E_PKG_GIT_UNSAFE",
                                                     "dependency '" + dep.alias + "' path '" + dep.rawPath
                                                         + "' escapes cloned git repository root"});
                }
                depSubdir = *relSub;
                depSource = "git+" + gitCtx.gitUrl + "#" + gitCtx.rev;
                childGitCtx = gitCtx;
                childGitCtx.subdir = depSubdir;
                if (gitCtx.vendored) {
                    if (const auto vDir = findVendoredDepDir(lockRoot, dep.alias); vDir.has_value()) {
                        depDir = *vDir;
                    } else if (gitCtx.subdir.empty() && !depSubdir.empty()) {
                        auto subExp = resolveGitSubdirSafe(curManifest.rootDir, depSubdir, dep.alias);
                        if (subExp) {
                            depDir = *subExp;
                        } else if (subExp.error().code == "E_PKG_GIT_UNSAFE") {
                            return std::unexpected(subExp.error());
                        }
                    }
                } else if (depSubdir.empty()) {
                    auto rootExp = validateGitRepoRootSafe(gitCtx.repoRoot, dep.alias);
                    if (!rootExp) {
                        return std::unexpected(rootExp.error());
                    }
                    depDir = *rootExp;
                } else {
                    auto subExp = resolveGitSubdirSafe(gitCtx.repoRoot, depSubdir, dep.alias);
                    if (!subExp) {
                        return std::unexpected(subExp.error());
                    }
                    depDir = *subExp;
                }
            } else if (dep.kind == DepKind::Path) {
                depDir = dep.path;
                depSource = formatSourceSpec(lockRoot.rootDir, canonicalOrSelf(depDir));
                std::error_code dirEc;
                if (!std::filesystem::is_directory(depDir, dirEc) || dirEc) {
                    if (const auto vDir = findVendoredDepDir(lockRoot, dep.alias); vDir.has_value()) {
                        depDir = *vDir;
                    }
                }
            } else if (dep.kind == DepKind::Git) {
                depSource = "git+" + dep.gitUrl + "#" + dep.rev;
                depSubdir = dep.subdir;
                if (const auto vDir = findVendoredDepDir(lockRoot, dep.alias); vDir.has_value()) {
                    depDir = *vDir;
                    childGitCtx.active = true;
                    childGitCtx.vendored = true;
                    childGitCtx.gitUrl = dep.gitUrl;
                    childGitCtx.rev = dep.rev;
                    childGitCtx.subdir = dep.subdir;
                } else if (const auto repoDir = findCachedGitRepoDir(dep.gitUrl, dep.rev); repoDir.has_value()) {
                    if (!dep.subdir.empty()) {
                        auto subExp = resolveGitSubdirSafe(*repoDir, dep.subdir, dep.alias);
                        if (!subExp) {
                            return std::unexpected(subExp.error());
                        }
                        depDir = *subExp;
                    } else {
                        if (containsSymlinkRec(*repoDir, 0)) {
                            return std::unexpected(LockError{"E_PKG_GIT_UNSAFE",
                                                             "git dependency '" + dep.alias
                                                                 + "' repository contains forbidden symbolic links"});
                        }
                        depDir = *repoDir;
                    }
                    childGitCtx.active = true;
                    childGitCtx.vendored = false;
                    childGitCtx.gitUrl = dep.gitUrl;
                    childGitCtx.rev = dep.rev;
                    childGitCtx.subdir = dep.subdir;
                    childGitCtx.repoRoot = *repoDir;
                } else if (dep.subdir.empty()) {
                    if (const auto lIt = lockedByName.find(dep.alias); lIt != lockedByName.end()
                        && lIt->second->source == depSource && lIt->second->subdir.empty()
                        && lIt->second->digest.starts_with("sha256:")) {
                        const auto hex = std::string_view(lIt->second->digest).substr(7U);
                        if (const auto cDir = findCachedPkgDirByHex(hex); cDir.has_value()) {
                            if (containsSymlinkRec(*cDir, 0)) {
                                return std::unexpected(LockError{
                                    "E_PKG_GIT_UNSAFE",
                                    "git dependency '" + dep.alias + "' repository contains forbidden symbolic links"});
                            }
                            depDir = *cDir;
                            childGitCtx.active = true;
                            childGitCtx.vendored = false;
                            childGitCtx.gitUrl = dep.gitUrl;
                            childGitCtx.rev = dep.rev;
                            childGitCtx.repoRoot = *cDir;
                        }
                    }
                }
            } else if (dep.kind == DepKind::Url) {
                depSource = "url+" + dep.url + "#sha256:" + dep.sha256;
                if (const auto vDir = findVendoredDepDir(lockRoot, dep.alias); vDir.has_value()) {
                    depDir = *vDir;
                } else if (const auto cDir = findCachedPkgDirByHex(dep.sha256); cDir.has_value()) {
                    depDir = *cDir;
                } else if (const auto lIt = lockedByName.find(dep.alias); lIt != lockedByName.end()
                           && lIt->second->source == depSource && lIt->second->subdir.empty()
                           && lIt->second->digest.starts_with("sha256:")) {
                    const auto hex = std::string_view(lIt->second->digest).substr(7U);
                    if (const auto cDir2 = findCachedPkgDirByHex(hex); cDir2.has_value()) {
                        depDir = *cDir2;
                    }
                }
            } else {
                // Registry dependency
                const std::string regPrefix = formatRegistrySourcePrefix(dep);
                depSource = regPrefix;
                isRegPrefix = true;
                if (const auto vDir = findVendoredDepDir(lockRoot, dep.alias); vDir.has_value()) {
                    depDir = *vDir;
                }
                if (const auto lIt = lockedByName.find(dep.alias); lIt != lockedByName.end()) {
                    const std::string& lSrc = lIt->second->source;
                    if (lSrc.starts_with(regPrefix)) {
                        depSource = lSrc;
                        depSubdir = lIt->second->subdir;
                        isRegPrefix = false;
                        const auto gitPos = lSrc.find("+git+");
                        const auto hashPos = lSrc.rfind('#');
                        if (gitPos != std::string::npos && hashPos != std::string::npos && hashPos > gitPos + 5U) {
                            const std::string_view gUrl =
                                std::string_view(lSrc).substr(gitPos + 5U, hashPos - (gitPos + 5U));
                            const std::string_view gRev = std::string_view(lSrc).substr(hashPos + 1U);
                            if (depDir.empty()) {
                                if (const auto repoDir = findCachedGitRepoDir(gUrl, gRev); repoDir.has_value()) {
                                    if (!depSubdir.empty()) {
                                        auto subExp = resolveGitSubdirSafe(*repoDir, depSubdir, dep.alias);
                                        if (!subExp) {
                                            return std::unexpected(subExp.error());
                                        }
                                        depDir = *subExp;
                                    } else {
                                        if (containsSymlinkRec(*repoDir, 0)) {
                                            return std::unexpected(
                                                LockError{"E_PKG_GIT_UNSAFE",
                                                          "git dependency '" + dep.alias
                                                              + "' repository contains forbidden symbolic links"});
                                        }
                                        depDir = *repoDir;
                                    }
                                    childGitCtx.active = true;
                                    childGitCtx.vendored = false;
                                    childGitCtx.gitUrl = std::string(gUrl);
                                    childGitCtx.rev = std::string(gRev);
                                    childGitCtx.subdir = depSubdir;
                                    childGitCtx.repoRoot = *repoDir;
                                }
                            } else {
                                childGitCtx.active = true;
                                childGitCtx.vendored = true;
                                childGitCtx.gitUrl = std::string(gUrl);
                                childGitCtx.rev = std::string(gRev);
                                childGitCtx.subdir = depSubdir;
                            }
                        }
                        if (depDir.empty()) {
                            const auto shaPos = lSrc.rfind("#sha256:");
                            if (shaPos != std::string::npos) {
                                const auto archHex = std::string_view(lSrc).substr(shaPos + 8U);
                                if (const auto cDir = findCachedPkgDirByHex(archHex); cDir.has_value()) {
                                    depDir = *cDir;
                                }
                            }
                            if (depDir.empty() && depSubdir.empty() && lIt->second->digest.starts_with("sha256:")) {
                                const auto hex = std::string_view(lIt->second->digest).substr(7U);
                                if (const auto cDir = findCachedPkgDirByHex(hex); cDir.has_value()) {
                                    if (gitPos != std::string::npos && containsSymlinkRec(*cDir, 0)) {
                                        return std::unexpected(
                                            LockError{"E_PKG_GIT_UNSAFE",
                                                      "git dependency '" + dep.alias
                                                          + "' repository contains forbidden symbolic links"});
                                    }
                                    depDir = *cDir;
                                }
                            }
                        }
                    }
                }
            }

            const auto canonDep = depDir.empty() ? std::filesystem::path{} : canonicalOrSelf(depDir);
            std::error_code ec;
            if (canonDep.empty() || !std::filesystem::is_directory(canonDep, ec) || ec) {
                return std::unexpected(
                    LockError{"E_LOCK_DEP_MISSING",
                              "dependency '" + dep.alias + "' directory does not exist: '" + depDir.string() + "'"});
            }

            const auto existing = seenNames.find(dep.alias);
            if (existing != seenNames.end()) {
                if (existing->second.dir != canonDep || existing->second.source != depSource
                    || existing->second.subdir != depSubdir) {
                    const std::string prevDisp = existing->second.source
                        + (existing->second.subdir.empty() ? "" : ":" + existing->second.subdir);
                    const std::string curDisp = depSource + (depSubdir.empty() ? "" : ":" + depSubdir);
                    return std::unexpected(LockError{"E_LOCK_CONFLICT",
                                                     "conflicting specifications for dependency '" + dep.alias + "': '"
                                                         + prevDisp + "' vs '" + curDisp + "'"});
                }
                continue;
            }
            seenNames.emplace(dep.alias, SeenDepEntry{canonDep, depSource, depSubdir});

            ResolvedDep rd;
            rd.name = dep.alias;
            rd.dir = canonDep;
            rd.source = depSource;
            rd.subdir = depSubdir;
            rd.overridden = isOverridden;
            rd.registryPrefixMatch = isRegPrefix;
            collected.push_back(std::move(rd));

            if (!visitedDirs.insert(canonDep.string()).second) {
                continue;
            }
            const auto depManifestPath = canonDep / "stria.toml";
            std::error_code mfEc;
            if (std::filesystem::is_regular_file(depManifestPath, mfEc) && !mfEc) {
                Manifest depManifest;
                DiagSink depDiags;
                if (!loadManifest(depManifestPath, depManifest, depDiags)) {
                    std::string detail = "failed to load dependency manifest '" + depManifestPath.string() + "'";
                    if (!depDiags.diagnostics().empty()) {
                        detail += ": " + depDiags.diagnostics().front().message;
                    }
                    return std::unexpected(LockError{"E_LOCK_MANIFEST", std::move(detail)});
                }
                if (auto sub = self(self, depManifest, childGitCtx); !sub) {
                    return sub;
                }
            }
        }
        return {};
    };

    visitedDirs.insert(canonicalOrSelf(lockRoot.rootDir).string());
    const GitRepoContext rootGitCtx;
    if (auto res = visitManifest(visitManifest, lockRoot, rootGitCtx); !res) {
        return std::unexpected(res.error());
    }

    if (lockRoot.hasWorkspace) {
        for (const auto& memRel : lockRoot.workspaceMembers) {
            const auto memDir = canonicalOrSelf(lockRoot.rootDir / memRel);
            const auto memManifestPath = memDir / "stria.toml";
            std::error_code mfEc;
            if (!std::filesystem::is_regular_file(memManifestPath, mfEc) || mfEc) {
                return std::unexpected(LockError{"E_LOCK_MANIFEST",
                                                 "workspace member '" + memRel + "' is missing stria.toml at '"
                                                     + memManifestPath.string() + "'"});
            }
            Manifest memManifest;
            DiagSink memDiags;
            if (!loadManifest(memManifestPath, memManifest, memDiags)) {
                std::string detail = "failed to load workspace member manifest '" + memManifestPath.string() + "'";
                if (!memDiags.diagnostics().empty()) {
                    detail += ": " + memDiags.diagnostics().front().message;
                }
                return std::unexpected(LockError{"E_LOCK_MANIFEST", std::move(detail)});
            }
            if (memManifest.hasWorkspace) {
                return std::unexpected(LockError{
                    "E_LOCK_MANIFEST", "nested [workspace] is not allowed in workspace member '" + memRel + "'"});
            }
            if (auto sub = visitManifest(visitManifest, memManifest, rootGitCtx); !sub) {
                return std::unexpected(sub.error());
            }
        }
    }

    std::sort(collected.begin(), collected.end(), [](const ResolvedDep& a, const ResolvedDep& b) {
        if (a.name != b.name) {
            return a.name < b.name;
        }
        if (a.source != b.source) {
            return a.source < b.source;
        }
        return a.subdir < b.subdir;
    });
    return collected;
}

} // namespace LockfileDetail

std::string sha256Hex(std::string_view data)
{
    Sha256 sha;
    sha.update(data);
    return sha.finalHex();
}

std::string gitRepoCacheKey(std::string_view gitUrl, std::string_view rev)
{
    std::string revLow(rev);
    for (char& c : revLow) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    Sha256 sha;
    sha.update(gitUrl);
    const char nul = '\0';
    sha.update(std::string_view(&nul, 1U));
    sha.update(revLow);
    return sha.finalHex();
}

std::expected<std::string, LockError> computeDependencyDigest(const std::filesystem::path& depDir)
{
    std::error_code ec;
    const auto canonDir = LockfileDetail::canonicalOrSelf(depDir);
    if (!std::filesystem::is_directory(canonDir, ec) || ec) {
        return std::unexpected(
            LockError{"E_LOCK_DEP_MISSING", "dependency directory does not exist: '" + depDir.string() + "'"});
    }

    std::vector<std::pair<std::string, std::filesystem::path>> files;

    const auto manifestPath = canonDir / "stria.toml";
    const auto manifestStat = std::filesystem::symlink_status(manifestPath, ec);
    if (!ec && !std::filesystem::is_symlink(manifestStat) && std::filesystem::is_regular_file(manifestStat)) {
        files.emplace_back("stria.toml", manifestPath);
    }

    std::vector<std::pair<std::string, std::filesystem::path>> striaFiles;
    std::filesystem::recursive_directory_iterator it(canonDir, std::filesystem::directory_options::none, ec);
    if (ec) {
        return std::unexpected(
            LockError{"E_LOCK_IO", "failed to scan dependency directory '" + canonDir.string() + "': " + ec.message()});
    }
    static constexpr int kMaxWalkDepth = 64;
    const std::filesystem::recursive_directory_iterator end;
    while (it != end) {
        if (it.depth() >= kMaxWalkDepth) {
            return std::unexpected(LockError{
                "E_LOCK_IO", "dependency directory '" + canonDir.string() + "' exceeds maximum nesting depth (64)"});
        }
        const auto& entry = *it;
        std::error_code entryEc;
        if (entry.is_symlink(entryEc) || entryEc) {
            it.disable_recursion_pending();
        } else if (entry.is_directory(entryEc) && !entryEc) {
            if (LockfileDetail::shouldSkipDirName(entry.path().filename())) {
                it.disable_recursion_pending();
            }
        } else if (entry.is_regular_file(entryEc) && !entryEc && entry.path().extension() == ".stria") {
            const auto rel = entry.path().lexically_relative(canonDir);
            if (!rel.empty()) {
                striaFiles.emplace_back(rel.lexically_normal().generic_string(), entry.path());
            }
        }
        it.increment(ec);
        if (ec) {
            return std::unexpected(LockError{
                "E_LOCK_IO", "failed scanning dependency directory '" + canonDir.string() + "': " + ec.message()});
        }
    }

    std::sort(striaFiles.begin(), striaFiles.end(), [](const auto& a, const auto& b) {
        return a.first < b.first;
    });
    for (auto& item : striaFiles) {
        files.push_back(std::move(item));
    }

    Sha256 sha;
    static constexpr char kDomain[] = "stria-lock-v1\0";
    sha.update(std::string_view(kDomain, sizeof(kDomain) - 1U));
    sha.updateU64(static_cast<uint64_t>(files.size()));

    for (const auto& [relPath, absPath] : files) {
        auto content = LockfileDetail::readBytes(absPath);
        if (!content) {
            return std::unexpected(content.error());
        }
        sha.updateU64(static_cast<uint64_t>(relPath.size()));
        sha.update(relPath);
        sha.updateU64(static_cast<uint64_t>(content->size()));
        sha.update(*content);
    }

    return "sha256:" + sha.finalHex();
}

std::filesystem::path resolvePackageCacheRoot()
{
    if (const char* envDir = std::getenv("STRIA_CACHE_DIR"); envDir != nullptr && envDir[0] != '\0') {
        return std::filesystem::path(envDir) / "pkg";
    }
    if (const char* xdg = std::getenv("XDG_CACHE_HOME"); xdg != nullptr && xdg[0] != '\0') {
        const std::filesystem::path xdgPath(xdg);
        if (xdgPath.is_absolute()) {
            return xdgPath / "stria" / "pkg";
        }
    }
    if (const char* home = std::getenv("HOME"); home != nullptr && home[0] != '\0') {
        const std::filesystem::path homePath(home);
        if (homePath.is_absolute()) {
            return homePath / ".cache" / "stria" / "pkg";
        }
    }
    return {};
}

std::filesystem::path resolveLockfilePath(const Manifest& manifest)
{
    if (!manifest.hasWorkspace) {
        if (const auto wsPath = findWorkspaceRoot(manifest.rootDir); wsPath.has_value()) {
            return wsPath->parent_path() / "stria.lock";
        }
    }
    return manifest.rootDir / "stria.lock";
}

std::expected<Lockfile, LockError> buildLockfile(const Manifest& manifest)
{
    const auto lockPath = resolveLockfilePath(manifest);
    std::optional<Lockfile> existingLock;
    if (auto loaded = loadLockfile(lockPath); loaded.has_value()) {
        existingLock = std::move(*loaded);
    }
    auto deps = LockfileDetail::collectDependencies(manifest, {}, existingLock ? &(*existingLock) : nullptr);
    if (!deps) {
        return std::unexpected(deps.error());
    }

    Lockfile lock;
    lock.version = 1;
    lock.packages.reserve(deps->size());
    for (const auto& dep : *deps) {
        auto digest = computeDependencyDigest(dep.dir);
        if (!digest) {
            return std::unexpected(digest.error());
        }
        lock.packages.push_back(LockPackage{dep.name, dep.source, std::move(*digest), dep.subdir});
    }
    return lock;
}

std::string formatLockfile(const Lockfile& lockfile)
{
    std::vector<LockPackage> sorted = lockfile.packages;
    std::sort(sorted.begin(), sorted.end(), [](const LockPackage& a, const LockPackage& b) {
        if (a.name != b.name) {
            return a.name < b.name;
        }
        if (a.source != b.source) {
            return a.source < b.source;
        }
        if (a.subdir != b.subdir) {
            return a.subdir < b.subdir;
        }
        return a.digest < b.digest;
    });

    std::ostringstream oss;
    oss << "# Generated by stria lock. Do not edit by hand.\n";
    oss << "version = " << lockfile.version << '\n';
    for (const auto& pkg : sorted) {
        oss << "\n[[package]]\n";
        oss << "name = " << LockfileDetail::escapeTomlString(pkg.name) << '\n';
        oss << "source = " << LockfileDetail::escapeTomlString(pkg.source) << '\n';
        if (!pkg.subdir.empty()) {
            oss << "subdir = " << LockfileDetail::escapeTomlString(pkg.subdir) << '\n';
        }
        oss << "digest = " << LockfileDetail::escapeTomlString(pkg.digest) << '\n';
    }
    return oss.str();
}

std::expected<Lockfile, LockError> parseLockfile(std::string_view text, std::string_view displayPath)
{
    Lockfile out;
    out.version = 0;

    bool inPackage = false;
    bool sawVersion = false;
    bool hasPkgName = false;
    bool hasPkgSource = false;
    bool hasPkgSubdir = false;
    bool hasPkgDigest = false;
    uint32_t lineNo = 0;
    size_t pos = 0;

    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            nl = text.size();
        }
        std::string_view rawLine = text.substr(pos, nl - pos);
        if (!rawLine.empty() && rawLine.back() == '\r') {
            rawLine.remove_suffix(1);
        }
        ++lineNo;

        const std::string stripped = LockfileDetail::stripTomlComment(rawLine);
        const std::string_view line = LockfileDetail::trimView(stripped);
        if (!line.empty()) {
            if (line == "[[package]]") {
                inPackage = true;
                hasPkgName = false;
                hasPkgSource = false;
                hasPkgSubdir = false;
                hasPkgDigest = false;
                out.packages.emplace_back();
            } else if (line.starts_with('[') && line.ends_with(']')) {
                return std::unexpected(LockError{"E_LOCK_PARSE",
                                                 std::string(displayPath) + ":" + std::to_string(lineNo)
                                                     + ": unexpected table header '" + std::string(line) + "'"});
            } else {
                const size_t eq = line.find('=');
                if (eq == std::string_view::npos) {
                    return std::unexpected(LockError{"E_LOCK_PARSE",
                                                     std::string(displayPath) + ":" + std::to_string(lineNo)
                                                         + ": expected 'key = value' in stria.lock"});
                }
                const std::string_view key = LockfileDetail::trimView(line.substr(0, eq));
                const std::string_view val = LockfileDetail::trimView(line.substr(eq + 1U));

                if (!inPackage) {
                    if (key == "version") {
                        if (sawVersion) {
                            return std::unexpected(LockError{"E_LOCK_PARSE",
                                                             std::string(displayPath) + ":" + std::to_string(lineNo)
                                                                 + ": duplicate 'version' key in stria.lock"});
                        }
                        uint32_t v = 0;
                        const auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), v);
                        if (ec != std::errc{} || ptr != val.data() + val.size() || v != 1U) {
                            return std::unexpected(LockError{"E_LOCK_PARSE",
                                                             std::string(displayPath) + ":" + std::to_string(lineNo)
                                                                 + ": unsupported stria.lock version (expected 1)"});
                        }
                        out.version = v;
                        sawVersion = true;
                    } else {
                        return std::unexpected(LockError{"E_LOCK_PARSE",
                                                         std::string(displayPath) + ":" + std::to_string(lineNo)
                                                             + ": unknown top-level key '" + std::string(key) + "'"});
                    }
                } else {
                    auto& pkg = out.packages.back();
                    std::string parsedStr;
                    if (key == "name") {
                        if (hasPkgName) {
                            return std::unexpected(LockError{"E_LOCK_PARSE",
                                                             std::string(displayPath) + ":" + std::to_string(lineNo)
                                                                 + ": duplicate package.name"});
                        }
                        if (!LockfileDetail::parseTomlString(val, parsedStr) || parsedStr.empty()) {
                            return std::unexpected(LockError{"E_LOCK_PARSE",
                                                             std::string(displayPath) + ":" + std::to_string(lineNo)
                                                                 + ": invalid package.name"});
                        }
                        pkg.name = std::move(parsedStr);
                        hasPkgName = true;
                    } else if (key == "source") {
                        if (hasPkgSource) {
                            return std::unexpected(LockError{"E_LOCK_PARSE",
                                                             std::string(displayPath) + ":" + std::to_string(lineNo)
                                                                 + ": duplicate package.source"});
                        }
                        if (!LockfileDetail::parseTomlString(val, parsedStr) || parsedStr.empty()) {
                            return std::unexpected(LockError{"E_LOCK_PARSE",
                                                             std::string(displayPath) + ":" + std::to_string(lineNo)
                                                                 + ": invalid package.source"});
                        }
                        pkg.source = std::move(parsedStr);
                        hasPkgSource = true;
                    } else if (key == "subdir") {
                        if (hasPkgSubdir) {
                            return std::unexpected(LockError{"E_LOCK_PARSE",
                                                             std::string(displayPath) + ":" + std::to_string(lineNo)
                                                                 + ": duplicate package.subdir"});
                        }
                        if (!LockfileDetail::parseTomlString(val, parsedStr) || !isValidGitSubdir(parsedStr)) {
                            return std::unexpected(LockError{"E_LOCK_PARSE",
                                                             std::string(displayPath) + ":" + std::to_string(lineNo)
                                                                 + ": invalid package.subdir"});
                        }
                        pkg.subdir = std::move(parsedStr);
                        hasPkgSubdir = true;
                    } else if (key == "digest") {
                        if (hasPkgDigest) {
                            return std::unexpected(LockError{"E_LOCK_PARSE",
                                                             std::string(displayPath) + ":" + std::to_string(lineNo)
                                                                 + ": duplicate package.digest"});
                        }
                        if (!LockfileDetail::parseTomlString(val, parsedStr)
                            || !LockfileDetail::isValidSha256Digest(parsedStr)) {
                            return std::unexpected(
                                LockError{"E_LOCK_PARSE",
                                          std::string(displayPath) + ":" + std::to_string(lineNo)
                                              + ": invalid package.digest (expected sha256:<64 lowercase hex>)"});
                        }
                        pkg.digest = std::move(parsedStr);
                        hasPkgDigest = true;
                    } else {
                        return std::unexpected(LockError{"E_LOCK_PARSE",
                                                         std::string(displayPath) + ":" + std::to_string(lineNo)
                                                             + ": unknown package key '" + std::string(key) + "'"});
                    }
                }
            }
        }

        if (nl >= text.size()) {
            break;
        }
        pos = nl + 1U;
    }

    if (!sawVersion || out.version != 1U) {
        return std::unexpected(
            LockError{"E_LOCK_PARSE", std::string(displayPath) + ": missing 'version = 1' header in stria.lock"});
    }

    std::unordered_set<std::string> seenNames;
    for (const auto& pkg : out.packages) {
        if (pkg.name.empty() || pkg.source.empty() || pkg.digest.empty()) {
            return std::unexpected(
                LockError{"E_LOCK_PARSE",
                          std::string(displayPath) + ": incomplete [[package]] entry (requires name, source, digest)"});
        }
        if (!seenNames.insert(pkg.name).second) {
            return std::unexpected(
                LockError{"E_LOCK_PARSE", std::string(displayPath) + ": duplicate package '" + pkg.name + "'"});
        }
    }

    return out;
}

std::expected<Lockfile, LockError> loadLockfile(const std::filesystem::path& path)
{
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec) {
        return std::unexpected(LockError{
            "E_LOCK_MISSING", "lockfile '" + path.string() + "' does not exist (run 'stria lock' to generate it)"});
    }
    auto text = LockfileDetail::readBytes(path);
    if (!text) {
        return std::unexpected(text.error());
    }
    return parseLockfile(*text, path.string());
}

std::expected<void, LockError> writeLockfileAtomic(const std::filesystem::path& path, const Lockfile& lockfile)
{
    if (path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            return std::unexpected(LockError{
                "E_LOCK_IO", "failed to create directory '" + path.parent_path().string() + "': " + ec.message()});
        }
    }

    const std::string content = formatLockfile(lockfile);
    std::error_code statEc;
    const auto existingStatus = std::filesystem::status(path, statEc);
    const bool preservePerms = (!statEc && std::filesystem::is_regular_file(existingStatus));

    static std::atomic<uint64_t> s_lockTmpSeq{0};
    std::filesystem::path tmpPath;

    auto removeTemp = [&]() {
        if (!tmpPath.empty()) {
            std::error_code rmEc;
            std::filesystem::remove(tmpPath, rmEc);
        }
    };

#if defined(__unix__) || defined(__APPLE__)
    {
        std::random_device rd;
        int fd = -1;
        for (int attempt = 0; attempt < 32; ++attempt) {
            const uint64_t seq = s_lockTmpSeq.fetch_add(1U, std::memory_order_relaxed);
            const uint32_t rnd = rd();
            tmpPath = std::filesystem::path(path.string() + ".tmp." + std::to_string(static_cast<long>(::getpid()))
                                            + "." + std::to_string(seq) + "." + std::to_string(rnd));
            fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
            if (fd >= 0) {
                break;
            }
            if (errno != EEXIST) {
                return std::unexpected(
                    LockError{"E_LOCK_IO", "failed to create temporary lockfile for '" + path.string() + "'"});
            }
        }
        if (fd < 0) {
            return std::unexpected(
                LockError{"E_LOCK_IO", "failed to allocate unique temporary lockfile for '" + path.string() + "'"});
        }
        size_t written = 0;
        while (written < content.size()) {
            const ssize_t n = ::write(fd, content.data() + written, content.size() - written);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ::close(fd);
                removeTemp();
                return std::unexpected(LockError{"E_LOCK_IO", "failed to write lockfile '" + path.string() + "'"});
            }
            written += static_cast<size_t>(n);
        }
        if (::close(fd) != 0) {
            removeTemp();
            return std::unexpected(LockError{"E_LOCK_IO", "failed to close lockfile '" + path.string() + "'"});
        }
    }
#else
    {
        const uint64_t seq = s_lockTmpSeq.fetch_add(1U, std::memory_order_relaxed);
        tmpPath = std::filesystem::path(path.string() + ".tmp." + std::to_string(seq));
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        if (!out.good()) {
            return std::unexpected(
                LockError{"E_LOCK_IO", "failed to create temporary lockfile for '" + path.string() + "'"});
        }
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.flush();
        if (!out.good()) {
            out.close();
            removeTemp();
            return std::unexpected(LockError{"E_LOCK_IO", "failed to write lockfile '" + path.string() + "'"});
        }
        out.close();
        if (out.fail()) {
            removeTemp();
            return std::unexpected(LockError{"E_LOCK_IO", "failed to close lockfile '" + path.string() + "'"});
        }
    }
#endif

    if (preservePerms) {
        std::error_code permEc;
        std::filesystem::permissions(tmpPath, existingStatus.permissions(), std::filesystem::perm_options::replace,
                                     permEc);
    }

    std::error_code renEc;
    std::filesystem::rename(tmpPath, path, renEc);
    if (renEc) {
        removeTemp();
        return std::unexpected(LockError{
            "E_LOCK_IO", "failed to rename temporary lockfile to '" + path.string() + "': " + renEc.message()});
    }
    return {};
}

std::expected<void, LockError>
verifyLockfileOffline(const Manifest& manifest,
                      const std::unordered_map<std::string, std::filesystem::path>& depOverrides)
{
    const auto lockPath = resolveLockfilePath(manifest);
    auto lock = loadLockfile(lockPath);
    if (!lock) {
        return std::unexpected(lock.error());
    }

    auto deps = LockfileDetail::collectDependencies(manifest, depOverrides, &(*lock));
    if (!deps) {
        return std::unexpected(deps.error());
    }

    std::unordered_map<std::string, const LockPackage*> lockedByName;
    lockedByName.reserve(lock->packages.size());
    for (const auto& pkg : lock->packages) {
        lockedByName.emplace(pkg.name, &pkg);
    }

    std::unordered_set<std::string> declaredNames;
    declaredNames.reserve(deps->size());
    for (const auto& dep : *deps) {
        declaredNames.insert(dep.name);
        if (dep.overridden) {
            continue;
        }
        const auto it = lockedByName.find(dep.name);
        if (it == lockedByName.end()) {
            return std::unexpected(LockError{"E_LOCK_UNRECORDED_DEP",
                                             "dependency '" + dep.name
                                                 + "' is declared in stria.toml but missing from '" + lockPath.string()
                                                 + "' (run 'stria lock' to update)"});
        }
        const bool sourceMatches =
            dep.registryPrefixMatch ? it->second->source.starts_with(dep.source) : (it->second->source == dep.source);
        if (!sourceMatches || it->second->subdir != dep.subdir) {
            return std::unexpected(LockError{
                "E_LOCK_SOURCE_MISMATCH",
                "dependency '" + dep.name + "' source mismatch against '" + lockPath.string() + "' (expected '"
                    + it->second->source + (it->second->subdir.empty() ? "" : ":" + it->second->subdir) + "', got '"
                    + dep.source + (dep.subdir.empty() ? "" : ":" + dep.subdir) + "')"});
        }
        auto actualDigest = computeDependencyDigest(dep.dir);
        if (!actualDigest) {
            return std::unexpected(actualDigest.error());
        }
        if (*actualDigest != it->second->digest) {
            return std::unexpected(LockError{"E_LOCK_DIGEST_MISMATCH",
                                             "dependency '" + dep.name + "' digest mismatch against '"
                                                 + lockPath.string() + "' (expected " + it->second->digest + ", got "
                                                 + *actualDigest + ")"});
        }
    }

    if (depOverrides.empty()) {
        for (const auto& pkg : lock->packages) {
            if (!declaredNames.contains(pkg.name)) {
                return std::unexpected(LockError{"E_LOCK_STALE_DEP",
                                                 "package '" + pkg.name + "' in '" + lockPath.string()
                                                     + "' is not declared in stria.toml (run 'stria lock' to update)"});
            }
        }
    }

    return {};
}

std::expected<void, LockError>
resolveManifestDependencies(Manifest& manifest,
                            const std::unordered_map<std::string, std::filesystem::path>& depOverrides, bool offline,
                            const Manifest* rootContext)
{
    const Manifest& contextManifest = rootContext ? *rootContext : manifest;
    if (offline && rootContext == nullptr) {
        if (auto verify = verifyLockfileOffline(manifest, depOverrides); !verify) {
            return verify;
        }
    }

    auto effRootExp = LockfileDetail::resolveEffectiveRootManifest(contextManifest);
    if (!effRootExp) {
        return std::unexpected(effRootExp.error());
    }
    const Manifest& lockRoot = *effRootExp;

    const auto lockPath = resolveLockfilePath(contextManifest);
    std::optional<Lockfile> lock;
    if (auto loaded = loadLockfile(lockPath); loaded.has_value()) {
        lock = std::move(*loaded);
    }

    std::unordered_map<std::string, const LockPackage*> lockedByName;
    if (lock) {
        for (const auto& pkg : lock->packages) {
            lockedByName.emplace(pkg.name, &pkg);
        }
    }

    manifest.pathDeps.clear();
    for (const auto& dep : manifest.deps) {
        std::filesystem::path resolvedDir;
        PathDependency resolvedEntry;
        resolvedEntry.alias = dep.alias;
        if (const auto ovIt = depOverrides.find(dep.alias); ovIt != depOverrides.end()) {
            resolvedDir = LockfileDetail::canonicalOrSelf(ovIt->second);
        } else if (dep.kind == DepKind::Path && manifest.fromGitRepo) {
            const auto relSub = LockfileDetail::resolveIntraRepoSubdir(manifest.gitSubdir, dep.rawPath);
            if (!relSub.has_value()) {
                return std::unexpected(LockError{"E_PKG_GIT_UNSAFE",
                                                 "dependency '" + dep.alias + "' path '" + dep.rawPath
                                                     + "' escapes cloned git repository root"});
            }
            const std::string childSubdir = *relSub;
            resolvedEntry.fromGitRepo = true;
            resolvedEntry.gitVendored = manifest.gitVendored;
            resolvedEntry.gitRepoRoot = manifest.gitRepoRoot;
            resolvedEntry.gitUrl = manifest.gitUrl;
            resolvedEntry.gitRev = manifest.gitRev;
            resolvedEntry.gitSubdir = childSubdir;
            if (manifest.gitVendored) {
                if (const auto vDir = LockfileDetail::findVendoredDepDir(lockRoot, dep.alias); vDir.has_value()) {
                    resolvedDir = *vDir;
                } else if (manifest.gitSubdir.empty() && !childSubdir.empty()) {
                    auto subExp = LockfileDetail::resolveGitSubdirSafe(manifest.rootDir, childSubdir, dep.alias);
                    if (subExp) {
                        resolvedDir = *subExp;
                    } else if (subExp.error().code == "E_PKG_GIT_UNSAFE") {
                        return std::unexpected(subExp.error());
                    }
                }
            } else if (childSubdir.empty()) {
                auto rootExp = LockfileDetail::validateGitRepoRootSafe(manifest.gitRepoRoot, dep.alias);
                if (!rootExp) {
                    return std::unexpected(rootExp.error());
                }
                resolvedDir = *rootExp;
            } else {
                auto subExp = LockfileDetail::resolveGitSubdirSafe(manifest.gitRepoRoot, childSubdir, dep.alias);
                if (!subExp) {
                    return std::unexpected(subExp.error());
                }
                resolvedDir = *subExp;
            }
        } else if (dep.kind == DepKind::Path) {
            resolvedDir = dep.path;
            std::error_code ec;
            if (!std::filesystem::is_directory(resolvedDir, ec) || ec) {
                if (const auto vDir = LockfileDetail::findVendoredDepDir(lockRoot, dep.alias); vDir.has_value()) {
                    resolvedDir = *vDir;
                }
            }
        } else {
            if (const auto vDir = LockfileDetail::findVendoredDepDir(lockRoot, dep.alias); vDir.has_value()) {
                resolvedDir = *vDir;
                if (dep.kind == DepKind::Git) {
                    resolvedEntry.fromGitRepo = true;
                    resolvedEntry.gitVendored = true;
                    resolvedEntry.gitUrl = dep.gitUrl;
                    resolvedEntry.gitRev = dep.rev;
                    resolvedEntry.gitSubdir = dep.subdir;
                } else if (dep.kind == DepKind::Registry) {
                    const std::string regPrefix = LockfileDetail::formatRegistrySourcePrefix(dep);
                    if (const auto lIt = lockedByName.find(dep.alias);
                        lIt != lockedByName.end() && lIt->second->source.starts_with(regPrefix)) {
                        const auto& lSrc = lIt->second->source;
                        const auto gitPos = lSrc.find("+git+");
                        const auto hashPos = lSrc.rfind('#');
                        if (gitPos != std::string::npos && hashPos != std::string::npos && hashPos > gitPos + 5U) {
                            resolvedEntry.fromGitRepo = true;
                            resolvedEntry.gitVendored = true;
                            resolvedEntry.gitUrl =
                                std::string(std::string_view(lSrc).substr(gitPos + 5U, hashPos - (gitPos + 5U)));
                            resolvedEntry.gitRev = std::string(std::string_view(lSrc).substr(hashPos + 1U));
                            resolvedEntry.gitSubdir = lIt->second->subdir;
                        }
                    }
                }
            } else if (dep.kind == DepKind::Git) {
                if (const auto repoDir = LockfileDetail::findCachedGitRepoDir(dep.gitUrl, dep.rev);
                    repoDir.has_value()) {
                    if (!dep.subdir.empty()) {
                        auto subExp = LockfileDetail::resolveGitSubdirSafe(*repoDir, dep.subdir, dep.alias);
                        if (!subExp) {
                            return std::unexpected(subExp.error());
                        }
                        resolvedDir = *subExp;
                    } else {
                        if (LockfileDetail::containsSymlinkRec(*repoDir, 0)) {
                            return std::unexpected(LockError{"E_PKG_GIT_UNSAFE",
                                                             "git dependency '" + dep.alias
                                                                 + "' repository contains forbidden symbolic links"});
                        }
                        resolvedDir = *repoDir;
                    }
                    resolvedEntry.fromGitRepo = true;
                    resolvedEntry.gitVendored = false;
                    resolvedEntry.gitRepoRoot = *repoDir;
                    resolvedEntry.gitUrl = dep.gitUrl;
                    resolvedEntry.gitRev = dep.rev;
                    resolvedEntry.gitSubdir = dep.subdir;
                }
            } else if (dep.kind == DepKind::Url) {
                if (const auto cDir = LockfileDetail::findCachedPkgDirByHex(dep.sha256); cDir.has_value()) {
                    resolvedDir = *cDir;
                }
            }
            if (resolvedDir.empty()) {
                if (const auto lIt = lockedByName.find(dep.alias); lIt != lockedByName.end()) {
                    bool sourceMatches = false;
                    if (dep.kind == DepKind::Git) {
                        sourceMatches = (lIt->second->source == ("git+" + dep.gitUrl + "#" + dep.rev))
                            && (lIt->second->subdir == dep.subdir);
                    } else if (dep.kind == DepKind::Url) {
                        sourceMatches = (lIt->second->source == ("url+" + dep.url + "#sha256:" + dep.sha256))
                            && lIt->second->subdir.empty();
                    } else if (dep.kind == DepKind::Registry) {
                        sourceMatches =
                            lIt->second->source.starts_with(LockfileDetail::formatRegistrySourcePrefix(dep));
                    }
                    if (sourceMatches) {
                        if (dep.kind == DepKind::Registry) {
                            const auto& lSrc = lIt->second->source;
                            const auto gitPos = lSrc.find("+git+");
                            const auto hashPos = lSrc.rfind('#');
                            if (gitPos != std::string::npos && hashPos != std::string::npos && hashPos > gitPos + 5U) {
                                const std::string_view gUrl =
                                    std::string_view(lSrc).substr(gitPos + 5U, hashPos - (gitPos + 5U));
                                const std::string_view gRev = std::string_view(lSrc).substr(hashPos + 1U);
                                if (const auto repoDir = LockfileDetail::findCachedGitRepoDir(gUrl, gRev);
                                    repoDir.has_value()) {
                                    if (!lIt->second->subdir.empty()) {
                                        auto subExp = LockfileDetail::resolveGitSubdirSafe(
                                            *repoDir, lIt->second->subdir, dep.alias);
                                        if (!subExp) {
                                            return std::unexpected(subExp.error());
                                        }
                                        resolvedDir = *subExp;
                                    } else {
                                        if (LockfileDetail::containsSymlinkRec(*repoDir, 0)) {
                                            return std::unexpected(
                                                LockError{"E_PKG_GIT_UNSAFE",
                                                          "git dependency '" + dep.alias
                                                              + "' repository contains forbidden symbolic links"});
                                        }
                                        resolvedDir = *repoDir;
                                    }
                                    resolvedEntry.fromGitRepo = true;
                                    resolvedEntry.gitVendored = false;
                                    resolvedEntry.gitRepoRoot = *repoDir;
                                    resolvedEntry.gitUrl = std::string(gUrl);
                                    resolvedEntry.gitRev = std::string(gRev);
                                    resolvedEntry.gitSubdir = lIt->second->subdir;
                                }
                            }
                        }
                        if (resolvedDir.empty()) {
                            const auto shaPos = lIt->second->source.rfind("#sha256:");
                            if (shaPos != std::string::npos) {
                                const auto archHex = std::string_view(lIt->second->source).substr(shaPos + 8U);
                                if (const auto cDir = LockfileDetail::findCachedPkgDirByHex(archHex);
                                    cDir.has_value()) {
                                    resolvedDir = *cDir;
                                }
                            }
                        }
                        if (resolvedDir.empty() && lIt->second->subdir.empty()
                            && lIt->second->digest.starts_with("sha256:")) {
                            const auto hex = std::string_view(lIt->second->digest).substr(7U);
                            if (const auto cDir = LockfileDetail::findCachedPkgDirByHex(hex); cDir.has_value()) {
                                const bool isGitBacked =
                                    dep.kind == DepKind::Git || lIt->second->source.find("+git+") != std::string::npos;
                                if (isGitBacked && LockfileDetail::containsSymlinkRec(*cDir, 0)) {
                                    return std::unexpected(
                                        LockError{"E_PKG_GIT_UNSAFE",
                                                  "git dependency '" + dep.alias
                                                      + "' repository contains forbidden symbolic links"});
                                }
                                resolvedDir = *cDir;
                                if (dep.kind == DepKind::Git) {
                                    resolvedEntry.fromGitRepo = true;
                                    resolvedEntry.gitVendored = false;
                                    resolvedEntry.gitRepoRoot = *cDir;
                                    resolvedEntry.gitUrl = dep.gitUrl;
                                    resolvedEntry.gitRev = dep.rev;
                                }
                            }
                        }
                    }
                }
            }
        }
        if (!resolvedDir.empty()) {
            resolvedEntry.path = resolvedDir;
            manifest.pathDeps.push_back(std::move(resolvedEntry));
        }
    }
    return {};
}

std::expected<std::pair<std::string, std::filesystem::path>, LockError> parseDepOverrideArg(std::string_view arg)
{
    const size_t eq = arg.find('=');
    if (eq == std::string_view::npos) {
        return std::unexpected(
            LockError{"E_CLI_INVALID_OVERRIDE",
                      "invalid '--override' value '" + std::string(arg) + "' (expected '<name>=<path>')"});
    }
    const std::string_view name = arg.substr(0, eq);
    const std::string_view pathStr = arg.substr(eq + 1U);
    if (name.empty()) {
        return std::unexpected(
            LockError{"E_CLI_INVALID_OVERRIDE",
                      "invalid '--override' value '" + std::string(arg) + "': dependency name must not be empty"});
    }
    if (name.find('/') != std::string_view::npos || name.find('\\') != std::string_view::npos
        || name.find('\0') != std::string_view::npos) {
        return std::unexpected(
            LockError{"E_CLI_INVALID_OVERRIDE", "invalid '--override' dependency name '" + std::string(name) + "'"});
    }
    if (pathStr.empty() || pathStr.find('\0') != std::string_view::npos) {
        return std::unexpected(
            LockError{"E_CLI_INVALID_OVERRIDE",
                      "invalid '--override' value '" + std::string(arg) + "': override path must not be empty"});
    }
    std::filesystem::path dirPath(pathStr);
    std::error_code ec;
    if (!std::filesystem::is_directory(dirPath, ec) || ec) {
        return std::unexpected(LockError{"E_CLI_INVALID_OVERRIDE",
                                         "override path for dependency '" + std::string(name)
                                             + "' is not an existing directory: '" + std::string(pathStr) + "'"});
    }
    const auto canon = LockfileDetail::canonicalOrSelf(dirPath);
    return std::make_pair(std::string(name), canon);
}

} // namespace Stria
