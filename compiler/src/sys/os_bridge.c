// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#define _POSIX_C_SOURCE 200809L

#include "os_bridge.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define STRIA_OS_MAX_FILE_BYTES ((size_t)268435456u)
#define STRIA_OS_STACK_PATH_CAP ((size_t)512u)

struct StriaOsBuf
{
    uint8_t* data;
    size_t len;
};

static char* stria_os_copy_path(const uint8_t* path, size_t path_len, char stack_buf[STRIA_OS_STACK_PATH_CAP],
                                int* heap_out)
{
    *heap_out = 0;
    if (path == NULL || path_len == 0u) {
        return NULL;
    }
    if (memchr(path, 0, path_len) != NULL) {
        return NULL;
    }
    if (path_len < STRIA_OS_STACK_PATH_CAP) {
        memcpy(stack_buf, path, path_len);
        stack_buf[path_len] = '\0';
        return stack_buf;
    }
    if (path_len == SIZE_MAX) {
        return NULL;
    }
    char* heap = (char*)malloc(path_len + 1u);
    if (heap == NULL) {
        return NULL;
    }
    memcpy(heap, path, path_len);
    heap[path_len] = '\0';
    *heap_out = 1;
    return heap;
}

static int32_t stria_os_write_all(int fd, const uint8_t* data, size_t len)
{
    if (len == 0u) {
        return 0;
    }
    if (data == NULL) {
        return -1;
    }
    size_t written = 0u;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        written += (size_t)n;
    }
    return 0;
}

StriaOsBuf* stria_os_read_file_open(const uint8_t* path, size_t path_len)
{
    char stack_path[STRIA_OS_STACK_PATH_CAP];
    int heap_path = 0;
    char* cpath = stria_os_copy_path(path, path_len, stack_path, &heap_path);
    if (cpath == NULL) {
        return NULL;
    }

    int fd = -1;
    for (;;) {
        fd = open(cpath, O_RDONLY | O_CLOEXEC);
        if (fd >= 0 || errno != EINTR) {
            break;
        }
    }
    if (heap_path) {
        free(cpath);
    }
    if (fd < 0) {
        return NULL;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || S_ISDIR(st.st_mode)) {
        close(fd);
        return NULL;
    }

    size_t cap = 4096u;
    if (S_ISREG(st.st_mode) && st.st_size >= 0) {
        uint64_t fsz = (uint64_t)st.st_size;
        if (fsz > (uint64_t)STRIA_OS_MAX_FILE_BYTES) {
            close(fd);
            return NULL;
        }
        size_t hinted = (fsz < (uint64_t)STRIA_OS_MAX_FILE_BYTES) ? ((size_t)fsz + 1u) : STRIA_OS_MAX_FILE_BYTES;
        if (hinted > cap) {
            cap = hinted;
        }
    }

    uint8_t* data = (uint8_t*)malloc(cap > 0u ? cap : 1u);
    if (data == NULL) {
        close(fd);
        return NULL;
    }

    size_t len = 0u;
    for (;;) {
        if (len == cap) {
            if (cap >= STRIA_OS_MAX_FILE_BYTES) {
                uint8_t extra = 0u;
                ssize_t probe = -1;
                for (;;) {
                    probe = read(fd, &extra, 1u);
                    if (probe >= 0 || errno != EINTR) {
                        break;
                    }
                }
                if (probe == 0) {
                    break;
                }
                free(data);
                close(fd);
                return NULL;
            }
            size_t next_cap = cap <= (STRIA_OS_MAX_FILE_BYTES / 2u) ? (cap * 2u) : STRIA_OS_MAX_FILE_BYTES;
            if (next_cap <= cap) {
                free(data);
                close(fd);
                return NULL;
            }
            uint8_t* grown = (uint8_t*)realloc(data, next_cap);
            if (grown == NULL) {
                free(data);
                close(fd);
                return NULL;
            }
            data = grown;
            cap = next_cap;
        }

        ssize_t n = read(fd, data + len, cap - len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(data);
            close(fd);
            return NULL;
        }
        if (n == 0) {
            break;
        }
        len += (size_t)n;
    }

    close(fd);

    StriaOsBuf* buf = (StriaOsBuf*)malloc(sizeof(StriaOsBuf));
    if (buf == NULL) {
        free(data);
        return NULL;
    }
    buf->data = data;
    buf->len = len;
    return buf;
}

size_t stria_os_buf_len(const StriaOsBuf* buf)
{
    if (buf == NULL) {
        return 0u;
    }
    return buf->len;
}

size_t stria_os_buf_copy(const StriaOsBuf* buf, uint8_t* dst, size_t dst_len)
{
    if (buf == NULL || dst == NULL || dst_len == 0u || buf->len == 0u || buf->data == NULL) {
        return 0u;
    }
    size_t to_copy = buf->len < dst_len ? buf->len : dst_len;
    memcpy(dst, buf->data, to_copy);
    return to_copy;
}

void stria_os_buf_close(StriaOsBuf* buf)
{
    if (buf == NULL) {
        return;
    }
    free(buf->data);
    free(buf);
}

int32_t stria_os_write_stdout(const uint8_t* data, size_t len)
{
    return stria_os_write_all(STDOUT_FILENO, data, len);
}

int32_t stria_os_write_stderr(const uint8_t* data, size_t len)
{
    return stria_os_write_all(STDERR_FILENO, data, len);
}

int32_t stria_os_write_file(const uint8_t* path, size_t path_len, const uint8_t* data, size_t data_len)
{
    char stack_path[STRIA_OS_STACK_PATH_CAP];
    int heap_path = 0;
    char* cpath = stria_os_copy_path(path, path_len, stack_path, &heap_path);
    if (cpath == NULL) {
        return -1;
    }

    int fd = -1;
    for (;;) {
        fd = open(cpath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0 || errno != EINTR) {
            break;
        }
    }
    if (heap_path) {
        free(cpath);
    }
    if (fd < 0) {
        return -1;
    }

    int32_t rc = stria_os_write_all(fd, data, data_len);
    if (close(fd) != 0) {
        rc = -1;
    }
    return rc;
}

int32_t stria_os_write_executable_file(const uint8_t* path, size_t path_len, const uint8_t* data, size_t data_len)
{
    char stack_path[STRIA_OS_STACK_PATH_CAP];
    int heap_path = 0;
    char* cpath = stria_os_copy_path(path, path_len, stack_path, &heap_path);
    if (cpath == NULL) {
        return -1;
    }

    int fd = -1;
    for (;;) {
        fd = open(cpath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
        if (fd >= 0 || errno != EINTR) {
            break;
        }
    }
    if (heap_path) {
        free(cpath);
    }
    if (fd < 0) {
        return -1;
    }

    int32_t rc = stria_os_write_all(fd, data, data_len);
    if (rc == 0) {
        struct stat st;
        if (fstat(fd, &st) != 0) {
            rc = -1;
        } else {
            // Mirror umask-filtered read bits onto execute bits so existing files also become executable.
            const mode_t mode = (st.st_mode & 07777u) | ((st.st_mode & 0444u) >> 2u);
            for (;;) {
                if (fchmod(fd, mode) == 0) {
                    break;
                }
                if (errno != EINTR) {
                    rc = -1;
                    break;
                }
            }
        }
    }
    if (close(fd) != 0) {
        rc = -1;
    }
    return rc;
}

static StriaOsBuf* stria_os_buf_from_bytes(const uint8_t* src, size_t len)
{
    if (len > 0u && src == NULL) {
        return NULL;
    }
    uint8_t* data = (uint8_t*)malloc(len > 0u ? len : 1u);
    if (data == NULL) {
        return NULL;
    }
    if (len > 0u) {
        memcpy(data, src, len);
    }
    StriaOsBuf* buf = (StriaOsBuf*)malloc(sizeof(StriaOsBuf));
    if (buf == NULL) {
        free(data);
        return NULL;
    }
    buf->data = data;
    buf->len = len;
    return buf;
}

int32_t stria_os_file_exists(const uint8_t* path, size_t path_len)
{
    char stack_path[STRIA_OS_STACK_PATH_CAP];
    int heap_path = 0;
    char* cpath = stria_os_copy_path(path, path_len, stack_path, &heap_path);
    if (cpath == NULL) {
        return 0;
    }
    struct stat st;
    int rc = stat(cpath, &st);
    if (heap_path) {
        free(cpath);
    }
    return (rc == 0 && S_ISREG(st.st_mode)) ? 1 : 0;
}

int32_t stria_os_is_dir(const uint8_t* path, size_t path_len)
{
    char stack_path[STRIA_OS_STACK_PATH_CAP];
    int heap_path = 0;
    char* cpath = stria_os_copy_path(path, path_len, stack_path, &heap_path);
    if (cpath == NULL) {
        return 0;
    }
    struct stat st;
    int rc = stat(cpath, &st);
    if (heap_path) {
        free(cpath);
    }
    return (rc == 0 && S_ISDIR(st.st_mode)) ? 1 : 0;
}

StriaOsBuf* stria_os_get_env_open(const uint8_t* name, size_t name_len)
{
    char stack_name[STRIA_OS_STACK_PATH_CAP];
    int heap_name = 0;
    char* cname = stria_os_copy_path(name, name_len, stack_name, &heap_name);
    if (cname == NULL) {
        return NULL;
    }
    const char* val = getenv(cname);
    if (heap_name) {
        free(cname);
    }
    if (val == NULL) {
        return NULL;
    }
    return stria_os_buf_from_bytes((const uint8_t*)val, strlen(val));
}

StriaOsBuf* stria_os_exe_path_open(void)
{
    size_t cap = 512u;
    for (;;) {
        char* tmp = (char*)malloc(cap);
        if (tmp == NULL) {
            return NULL;
        }
        ssize_t n = readlink("/proc/self/exe", tmp, cap);
        if (n < 0) {
            free(tmp);
            return NULL;
        }
        if ((size_t)n < cap) {
            StriaOsBuf* buf = stria_os_buf_from_bytes((const uint8_t*)tmp, (size_t)n);
            free(tmp);
            return buf;
        }
        free(tmp);
        if (cap >= 65536u) {
            return NULL;
        }
        cap *= 2u;
    }
}

StriaOsBuf* stria_os_cwd_open(void)
{
    size_t cap = 512u;
    for (;;) {
        char* tmp = (char*)malloc(cap);
        if (tmp == NULL) {
            return NULL;
        }
        if (getcwd(tmp, cap) != NULL) {
            StriaOsBuf* buf = stria_os_buf_from_bytes((const uint8_t*)tmp, strlen(tmp));
            free(tmp);
            return buf;
        }
        int err = errno;
        free(tmp);
        if (err != ERANGE || cap >= 65536u) {
            return NULL;
        }
        cap *= 2u;
    }
}

double stria_os_parse_f64(const uint8_t* data, size_t len)
{
    if (data == NULL || len == 0u) {
        return 0.0;
    }
    char stack_buf[256];
    char* buf = stack_buf;
    int heap = 0;
    if (len >= sizeof(stack_buf)) {
        if (len == SIZE_MAX) {
            return 0.0;
        }
        buf = (char*)malloc(len + 1u);
        if (buf == NULL) {
            return 0.0;
        }
        heap = 1;
    }
    size_t out = 0u;
    for (size_t i = 0u; i < len; ++i) {
        const uint8_t b = data[i];
        if (b == (uint8_t)'_') {
            continue;
        }
        buf[out++] = (char)b;
    }
    if (out >= 3u && buf[out - 3u] == 'f'
        && ((buf[out - 2u] == '3' && buf[out - 1u] == '2') || (buf[out - 2u] == '6' && buf[out - 1u] == '4'))) {
        out -= 3u;
    }
    buf[out] = '\0';
    char* end = NULL;
    const double val = strtod(buf, &end);
    if (heap) {
        free(buf);
    }
    return val;
}
