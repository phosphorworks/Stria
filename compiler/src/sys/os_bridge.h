// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <stddef.h>
#include <stdint.h>

typedef struct StriaOsBuf StriaOsBuf;

StriaOsBuf* stria_os_read_file_open(const uint8_t* path, size_t path_len);
size_t stria_os_buf_len(const StriaOsBuf* buf);
size_t stria_os_buf_copy(const StriaOsBuf* buf, uint8_t* dst, size_t dst_len);
void stria_os_buf_close(StriaOsBuf* buf);

int32_t stria_os_write_stdout(const uint8_t* data, size_t len);
int32_t stria_os_write_stderr(const uint8_t* data, size_t len);
int32_t stria_os_write_file(const uint8_t* path, size_t path_len, const uint8_t* data, size_t data_len);
int32_t stria_os_write_executable_file(const uint8_t* path, size_t path_len, const uint8_t* data, size_t data_len);

int32_t stria_os_file_exists(const uint8_t* path, size_t path_len);
int32_t stria_os_is_dir(const uint8_t* path, size_t path_len);
StriaOsBuf* stria_os_get_env_open(const uint8_t* name, size_t name_len);
StriaOsBuf* stria_os_exe_path_open(void);
StriaOsBuf* stria_os_cwd_open(void);
double stria_os_parse_f64(const uint8_t* data, size_t len);
