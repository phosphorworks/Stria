// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstddef>
#include <cstring>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

namespace Stria {

// Contiguous chunked monotonic byte arena with pointer-stable allocations.
class ByteSlabArena
{
public:
    static constexpr size_t kDefaultSlabSize = 64U * 1024U;

    ByteSlabArena() = default;
    ByteSlabArena(const ByteSlabArena&) = delete;
    ByteSlabArena& operator=(const ByteSlabArena&) = delete;

    ByteSlabArena(ByteSlabArena&& other) noexcept
        : m_slabs(std::move(other.m_slabs))
        , m_cur(std::exchange(other.m_cur, nullptr))
        , m_remaining(std::exchange(other.m_remaining, 0U))
        , m_totalBytes(std::exchange(other.m_totalBytes, 0U))
    {
    }

    ByteSlabArena& operator=(ByteSlabArena&& other) noexcept
    {
        if (this != &other) {
            m_slabs = std::move(other.m_slabs);
            m_cur = std::exchange(other.m_cur, nullptr);
            m_remaining = std::exchange(other.m_remaining, 0U);
            m_totalBytes = std::exchange(other.m_totalBytes, 0U);
        }
        return *this;
    }

    const char* allocateCopy(std::string_view text)
    {
        if (text.empty()) {
            return "";
        }
        const size_t n = text.size();
        if (n > m_remaining) {
            if (n > kDefaultSlabSize) {
                auto slab = std::make_unique_for_overwrite<char[]>(n);
                char* dst = slab.get();
                std::memcpy(dst, text.data(), n);
                m_slabs.push_back(std::move(slab));
                m_totalBytes += n;
                return dst;
            }
            auto slab = std::make_unique_for_overwrite<char[]>(kDefaultSlabSize);
            char* base = slab.get();
            m_slabs.push_back(std::move(slab));
            m_cur = base;
            m_remaining = kDefaultSlabSize;
        }
        char* dst = m_cur;
        std::memcpy(dst, text.data(), n);
        m_cur += n;
        m_remaining -= n;
        m_totalBytes += n;
        return dst;
    }

    size_t usedBytes() const
    {
        return m_totalBytes;
    }

    size_t slabCount() const
    {
        return m_slabs.size();
    }

private:
    std::vector<std::unique_ptr<char[]>> m_slabs;
    char* m_cur = nullptr;
    size_t m_remaining = 0U;
    size_t m_totalBytes = 0U;
};

} // namespace Stria
