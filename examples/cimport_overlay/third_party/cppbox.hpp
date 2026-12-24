// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstdint>
#include <stdexcept>
#include <vector>

struct Vec2Cpp
{
    float x;
    float y;
};

inline Vec2Cpp cpp_vec_add(Vec2Cpp a, Vec2Cpp b)
{
    return Vec2Cpp{a.x + b.x, a.y + b.y};
}

class Accumulator
{
public:
    explicit Accumulator(int32_t seed)
    {
        if (seed < 0) {
            throw std::runtime_error("negative seed rejected");
        }
        m_values.push_back(seed);
    }

    void push(int32_t value)
    {
        if (value < 0) {
            throw std::runtime_error("negative value rejected");
        }
        m_values.push_back(value);
    }

    int32_t total() const
    {
        int32_t sum = 0;
        for (int32_t v : m_values) {
            sum += v;
        }
        return sum;
    }

    int32_t count() const
    {
        return static_cast<int32_t>(m_values.size());
    }

private:
    std::vector<int32_t> m_values;
};
