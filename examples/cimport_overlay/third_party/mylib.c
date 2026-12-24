// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "mylib.h"

#include <stdlib.h>
#include <string.h>

struct MyBuf
{
    int32_t value;
};

MyVec2 mylib_vec_combine(MyVec2 a, MyVec2 b, MyMode mode)
{
    MyVec2 out = {0.0f, 0.0f};
    if (mode == MY_MODE_ADD) {
        out.x = a.x + b.x;
        out.y = a.y + b.y;
    } else if (mode == MY_MODE_MUL) {
        out.x = a.x * b.x;
        out.y = a.y * b.y;
    } else {
        out.x = a.x - b.x;
        out.y = a.y - b.y;
    }
    return out;
}

int32_t mylib_divmod(int32_t a, int32_t b, int32_t* out_q, int32_t* out_r)
{
    if (b == 0 || !out_q || !out_r) {
        return -1;
    }
    *out_q = a / b;
    *out_r = a % b;
    return 0;
}

int64_t mylib_sum_i32(const int32_t* data, size_t len)
{
    int64_t total = MYLIB_BONUS;
    for (size_t i = 0; i < len; ++i) {
        total += (int64_t)data[i];
    }
    return total;
}

void mylib_scale_i32(int32_t* data, size_t len, int32_t factor)
{
    for (size_t i = 0; i < len; ++i) {
        data[i] *= factor;
    }
}

size_t mylib_cstr_len(const char* s)
{
    return s ? strlen(s) : 0u;
}

MyBuf* mylib_buf_create(int32_t initial)
{
    if (initial < 0) {
        return NULL;
    }
    MyBuf* b = (MyBuf*)calloc(1u, sizeof(MyBuf));
    if (!b) {
        return NULL;
    }
    b->value = initial;
    return b;
}

int32_t mylib_buf_get(const MyBuf* buf)
{
    return buf ? buf->value : 0;
}

void mylib_buf_add(MyBuf* buf, int32_t delta)
{
    if (buf) {
        buf->value += delta;
    }
}

void mylib_buf_destroy(MyBuf* buf)
{
    free(buf);
}
