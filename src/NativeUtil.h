// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <locale>
#include <sstream>
#include <string>
#include <string_view>

namespace Stria::NativeUtil {

inline constexpr size_t kInvalidPos = static_cast<size_t>(-1);

[[nodiscard]] inline uint32_t alignUpU32(uint32_t value, uint32_t align)
{
    if (align <= 1U) {
        return value;
    }
    const uint32_t rem = value % align;
    return (rem == 0U) ? value : (value + (align - rem));
}

[[nodiscard]] inline std::expected<uint64_t, std::string> checkedAlignUpU64(uint64_t value, uint64_t align)
{
    if (align <= 1ULL) {
        return value;
    }
    const uint64_t rem = value % align;
    if (rem == 0ULL) {
        return value;
    }
    const uint64_t pad = align - rem;
    if (value > std::numeric_limits<uint64_t>::max() - pad) {
        return std::unexpected("alignment overflow");
    }
    return value + pad;
}

[[nodiscard]] inline std::expected<uint32_t, std::string> checkedU32(uint64_t value, const char* what)
{
    if (value > std::numeric_limits<uint32_t>::max()) {
        return std::unexpected(std::string(what) + " exceeds 32-bit range");
    }
    return static_cast<uint32_t>(value);
}

[[nodiscard]] inline uint64_t parseU64Literal(std::string_view raw)
{
    size_t i = 0U;
    uint64_t base = 10ULL;
    if (raw.size() >= 2U && raw[0] == '0') {
        if (raw[1] == 'x' || raw[1] == 'X') {
            base = 16ULL;
            i = 2U;
        } else if (raw[1] == 'b' || raw[1] == 'B') {
            base = 2ULL;
            i = 2U;
        } else if (raw[1] == 'o' || raw[1] == 'O') {
            base = 8ULL;
            i = 2U;
        }
    }
    uint64_t acc = 0ULL;
    for (; i < raw.size(); ++i) {
        const char ch = raw[i];
        if (ch == '_') {
            continue;
        }
        uint64_t digit = 0ULL;
        if (ch >= '0' && ch <= '9') {
            digit = static_cast<uint64_t>(ch - '0');
        } else if (base == 16ULL && ch >= 'a' && ch <= 'f') {
            digit = static_cast<uint64_t>(10 + (ch - 'a'));
        } else if (base == 16ULL && ch >= 'A' && ch <= 'F') {
            digit = static_cast<uint64_t>(10 + (ch - 'A'));
        } else {
            break;
        }
        if (digit >= base) {
            break;
        }
        acc = (acc * base) + digit;
    }
    return acc;
}

struct U128Parts
{
    uint64_t lo = 0ULL;
    uint64_t hi = 0ULL;
};

[[nodiscard]] inline U128Parts parseU128Literal(std::string_view raw)
{
    size_t i = 0U;
    uint64_t base = 10ULL;
    if (raw.size() >= 2U && raw[0] == '0') {
        if (raw[1] == 'x' || raw[1] == 'X') {
            base = 16ULL;
            i = 2U;
        } else if (raw[1] == 'b' || raw[1] == 'B') {
            base = 2ULL;
            i = 2U;
        } else if (raw[1] == 'o' || raw[1] == 'O') {
            base = 8ULL;
            i = 2U;
        }
    }
    uint64_t lo = 0ULL;
    uint64_t hi = 0ULL;
    for (; i < raw.size(); ++i) {
        const char ch = raw[i];
        if (ch == '_') {
            continue;
        }
        uint64_t digit = 0ULL;
        if (ch >= '0' && ch <= '9') {
            digit = static_cast<uint64_t>(ch - '0');
        } else if (base == 16ULL && ch >= 'a' && ch <= 'f') {
            digit = static_cast<uint64_t>(10 + (ch - 'a'));
        } else if (base == 16ULL && ch >= 'A' && ch <= 'F') {
            digit = static_cast<uint64_t>(10 + (ch - 'A'));
        } else {
            break;
        }
        if (digit >= base) {
            break;
        }
        const uint64_t loL = lo & 0xFFFFFFFFULL;
        const uint64_t loH = lo >> 32U;
        const uint64_t p0 = (loL * base) + digit;
        const uint64_t p1 = (loH * base) + (p0 >> 32U);
        const uint64_t carry = p1 >> 32U;
        hi = (hi * base) + carry;
        lo = (p0 & 0xFFFFFFFFULL) | ((p1 & 0xFFFFFFFFULL) << 32U);
    }
    return U128Parts{lo, hi};
}

[[nodiscard]] inline double parseDecimalF64Fallback(const std::string& clean)
{
    std::istringstream ss(clean);
    ss.imbue(std::locale::classic());
    double val = 0.0;
    if (!(ss >> val) || !ss.eof()) {
        return 0.0;
    }
    return val;
}

template<typename FloatT = double>
[[nodiscard]] inline double parseDecimalF64(const std::string& clean)
{
    if constexpr (requires(const char* first, const char* last, FloatT& out) { std::from_chars(first, last, out); }) {
        FloatT val = 0.0;
        const auto [ptr, ec] = std::from_chars(clean.data(), clean.data() + clean.size(), val);
        if (ec == std::errc{} && ptr == clean.data() + clean.size()) {
            return static_cast<double>(val);
        }
        return 0.0;
    } else {
        return parseDecimalF64Fallback(clean);
    }
}

[[nodiscard]] inline double parseF64Literal(std::string_view raw)
{
    std::string clean;
    clean.reserve(raw.size());
    for (size_t i = 0U; i < raw.size(); ++i) {
        const char ch = raw[i];
        if (ch == '_') {
            continue;
        }
        if (ch == 'f' || ch == 'F') {
            break;
        }
        const bool isDigit = (ch >= '0' && ch <= '9');
        const bool isAllowed = isDigit || ch == '.' || ch == 'e' || ch == 'E' || ch == '+' || ch == '-';
        if (!isAllowed) {
            return 0.0;
        }
        clean.push_back(ch);
    }
    if (clean.empty() || clean.front() == '+') {
        return 0.0;
    }
    return parseDecimalF64(clean);
}

[[nodiscard]] inline std::string unquoteStringLit(std::string_view raw)
{
    std::string out;
    if (raw.size() < 2U) {
        return out;
    }
    size_t i = 1U;
    const size_t end = raw.size() - 1U;
    while (i < end) {
        if (raw[i] == '\\' && i + 1U < end) {
            const char esc = raw[i + 1U];
            i += 2U;
            switch (esc) {
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            case '0':
                out.push_back('\0');
                break;
            case '\\':
                out.push_back('\\');
                break;
            case '"':
                out.push_back('"');
                break;
            case '\'':
                out.push_back('\'');
                break;
            case 'x': {
                if (i + 2U <= end) {
                    auto hexVal = [](char c) -> int {
                        if (c >= '0' && c <= '9') {
                            return c - '0';
                        }
                        if (c >= 'a' && c <= 'f') {
                            return 10 + (c - 'a');
                        }
                        if (c >= 'A' && c <= 'F') {
                            return 10 + (c - 'A');
                        }
                        return -1;
                    };
                    const int hi = hexVal(raw[i]);
                    const int lo = hexVal(raw[i + 1U]);
                    if (hi >= 0 && lo >= 0) {
                        out.push_back(static_cast<char>((hi << 4) | lo));
                        i += 2U;
                        break;
                    }
                }
                out.push_back('x');
                break;
            }
            default:
                out.push_back(esc);
                break;
            }
        } else {
            out.push_back(raw[i]);
            ++i;
        }
    }
    return out;
}

} // namespace Stria::NativeUtil
