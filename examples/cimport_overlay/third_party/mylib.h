// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <stddef.h>
#include <stdint.h>

#define MYLIB_VERSION_NUM 42
#define MYLIB_TAG "mylib-v1"
#ifndef MYLIB_BONUS
#define MYLIB_BONUS 0
#endif

typedef struct MyVec2
{
    float x;
    float y;
} MyVec2;

typedef enum MyMode {
    MY_MODE_ADD = 0,
    MY_MODE_MUL = 1,
    MY_MODE_SUB = 2,
} MyMode;

typedef struct MyBuf MyBuf;

MyVec2 mylib_vec_combine(MyVec2 a, MyVec2 b, MyMode mode);
int32_t mylib_divmod(int32_t a, int32_t b, int32_t* out_q, int32_t* out_r);
int64_t mylib_sum_i32(const int32_t* data, size_t len);
void mylib_scale_i32(int32_t* data, size_t len, int32_t factor);
size_t mylib_cstr_len(const char* s);
MyBuf* mylib_buf_create(int32_t initial);
int32_t mylib_buf_get(const MyBuf* buf);
void mylib_buf_add(MyBuf* buf, int32_t delta);
void mylib_buf_destroy(MyBuf* buf);
