/* In-memory stand-in for the SYS_FILE_* syscalls a PE32 CRT issues, applying
 * the kernel's own argument rules (kernel/subsystems/win32/file_syscall.cpp
 * and the SYS_FILE_QUERY_ATTRIBUTES case in kernel/syscall/syscall.cpp):
 * a path needs its length in the second slot and a NUL within it, the
 * attribute query needs a 56-byte output buffer, rename needs both lengths,
 * SYS_FILE_SEEK sees a 32-bit offset zero-extended, and one read or write
 * moves at most 4096 bytes (kStageBytes; kSyscallWriteMax for SYS_WRITE).
 * Create and rename refuse a name that is on no volume (ramfs is read-only).
 * A file marked `stream` stands for a pipe: what is read is gone, and a read
 * that finds nothing would wait for the writer (counted in g_fk_waits).
 *
 * Include once, from the test's main TU. Single-threaded. */
#ifndef DUETOS_DP_WIN32_CRT32_KERNEL_H
#define DUETOS_DP_WIN32_CRT32_KERNEL_H

#include "k32_name_runtimes.h"

#include <stdint.h>
#include <string.h>

#define FK_FILES 16
#define FK_HANDLES 16
#define FK_CAP 16384
#define FK_CHUNK 4096u
#define FK_HANDLE_BASE 0x1100u
#define FK_FAIL (-1)
#define FK_STATUS_INVALID ((int)0xC000000Du)
#define FK_STATUS_NOT_FOUND ((int)0xC0000034u)
#define FK_STATUS_COLLISION ((int)0xC0000035u)

struct fk_file
{
    char path[264];
    unsigned char data[FK_CAP];
    int64_t size;
    int read_only;
    int stream;
    int used;
};

struct fk_handle
{
    int file; /* index into g_fk_files, -1 = free */
    int64_t pos;
};

static struct fk_file g_fk_files[FK_FILES];
static struct fk_handle g_fk_handles[FK_HANDLES];
static uint64_t g_fk_stdout_bytes;
static int g_fk_waits;
static int g_fk_state_queries;

static void fk_reset(void)
{
    memset(g_fk_files, 0, sizeof(g_fk_files));
    g_fk_stdout_bytes = 0;
    g_fk_waits = 0;
    g_fk_state_queries = 0;
    for (int i = 0; i < FK_HANDLES; ++i)
    {
        g_fk_handles[i].file = -1;
        g_fk_handles[i].pos = 0;
    }
}

static int fk_find(const char* path)
{
    for (int i = 0; i < FK_FILES; ++i)
    {
        if (g_fk_files[i].used && strcmp(g_fk_files[i].path, path) == 0)
            return i;
    }
    return -1;
}

static int fk_add(const char* path, const char* content, int read_only)
{
    for (int i = 0; i < FK_FILES; ++i)
    {
        if (g_fk_files[i].used)
            continue;
        g_fk_files[i].used = 1;
        g_fk_files[i].read_only = read_only;
        strncpy(g_fk_files[i].path, path, sizeof(g_fk_files[i].path) - 1);
        g_fk_files[i].size = (int64_t)strlen(content);
        memcpy(g_fk_files[i].data, content, strlen(content));
        return i;
    }
    return -1;
}

/* mm::CopyUserCString(kpath, len + 1, user): fails without a NUL in range. */
static int fk_on_volume(const char* path)
{
    return strncmp(path, "/disk/", 6) == 0;
}

static const char* fk_path(unsigned long long ptr, unsigned long long len)
{
    name_seen((const char*)(uintptr_t)ptr, len);
    if (len == 0u || len >= 256u || ptr == 0u)
        return (const char*)0;
    const char* p = (const char*)(uintptr_t)ptr;
    for (unsigned long long i = 0; i <= len; ++i)
    {
        if (p[i] == '\0')
            return p;
    }
    return (const char*)0;
}

static int fk_open_file(int file)
{
    for (int i = 0; i < FK_HANDLES; ++i)
    {
        if (g_fk_handles[i].file >= 0)
            continue;
        g_fk_handles[i].file = file;
        g_fk_handles[i].pos = 0;
        return (int)(FK_HANDLE_BASE + (unsigned)i);
    }
    return FK_FAIL;
}

static struct fk_handle* fk_handle(unsigned long long h)
{
    if (h < FK_HANDLE_BASE || h >= FK_HANDLE_BASE + FK_HANDLES)
        return (struct fk_handle*)0;
    struct fk_handle* out = &g_fk_handles[h - FK_HANDLE_BASE];
    return out->file >= 0 ? out : (struct fk_handle*)0;
}

static int fk_syscall(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                      unsigned long long a4)
{
    struct fk_handle* h;
    const char* path;
    switch (nr)
    {
    case 2u: /* SYS_WRITE */
    {
        const unsigned long long take = a3 > FK_CHUNK ? FK_CHUNK : a3;
        g_fk_stdout_bytes += take;
        return (int)take;
    }
    case 20u: /* SYS_FILE_OPEN: bits 30/31 of the length are flags. */
    {
        path = fk_path(a1, a2 & 0x3FFFFFFFull);
        const int file = path ? fk_find(path) : -1;
        return file >= 0 ? fk_open_file(file) : FK_FAIL;
    }
    case 44u: /* SYS_FILE_CREATE: r10 = initial-content length, <= 4096. */
    {
        path = fk_path(a1, a2);
        if (!path || a4 != 0u || !fk_on_volume(path) || fk_find(path) >= 0)
            return FK_FAIL;
        const int file = fk_add(path, "", 0);
        return file >= 0 ? fk_open_file(file) : FK_FAIL;
    }
    case 21u: /* SYS_FILE_READ */
    {
        h = fk_handle(a1);
        if (!h)
            return FK_FAIL;
        const struct fk_file* f = &g_fk_files[h->file];
        int64_t n = f->size - h->pos;
        if (n <= 0)
        {
            g_fk_waits += f->stream;
            return 0;
        }
        if ((uint64_t)n > a3)
            n = (int64_t)a3;
        if (n > (int64_t)FK_CHUNK)
            n = (int64_t)FK_CHUNK;
        memcpy((void*)(uintptr_t)a2, f->data + h->pos, (size_t)n);
        h->pos += n;
        return (int)n;
    }
    case 43u: /* SYS_FILE_WRITE */
    {
        h = fk_handle(a1);
        if (a3 > FK_CHUNK)
            a3 = FK_CHUNK;
        if (!h || h->pos < 0 || (uint64_t)h->pos + a3 > FK_CAP)
            return FK_FAIL;
        struct fk_file* f = &g_fk_files[h->file];
        memcpy(f->data + h->pos, (const void*)(uintptr_t)a2, (size_t)a3);
        h->pos += (int64_t)a3;
        if (h->pos > f->size)
            f->size = h->pos;
        return (int)a3;
    }
    case 22u: /* SYS_FILE_CLOSE */
        h = fk_handle(a1);
        if (h)
            h->file = -1;
        return 0;
    case 23u: /* SYS_FILE_SEEK: rsi arrives zero-extended from an i386 caller. */
    {
        h = fk_handle(a1);
        if (!h)
            return FK_FAIL;
        const int64_t off = (int64_t)(a2 & 0xFFFFFFFFull);
        const int64_t size = g_fk_files[h->file].size;
        const int64_t next = a3 == 0u ? off : (a3 == 1u ? h->pos + off : size + off);
        h->pos = next > size ? size : next;
        return (int)h->pos;
    }
    case 24u: /* SYS_FILE_FSTAT */
    {
        h = fk_handle(a1);
        if (!h)
            return FK_FAIL;
        const uint64_t size = (uint64_t)g_fk_files[h->file].size;
        memcpy((void*)(uintptr_t)a2, &size, sizeof(size));
        return 0;
    }
    case 232u: /* SYS_FILE_TRUNCATE */
    {
        h = fk_handle(a1);
        if (!h)
            return FK_FAIL;
        g_fk_files[h->file].size = (int64_t)a2;
        return 0;
    }
    case 240u: /* SYS_WIN32_EXT_OP, op 1 = FileSeek64, op 15 = PipeState */
    {
        h = fk_handle(a2);
        if (a1 == 15u)
        {
            if (!h || a3 == 0u || a4 != 0u)
                return FK_FAIL;
            ++g_fk_state_queries;
            const struct fk_file* f = &g_fk_files[h->file];
            const uint32_t state[4] = {f->stream ? 3u : 1u, 0u, f->stream ? (uint32_t)(f->size - h->pos) : 0u, 0u};
            memcpy((void*)(uintptr_t)a3, state, sizeof(state));
            return 0;
        }
        if (a1 != 1u || !h || a3 == 0u || a4 > 2u)
            return FK_FAIL;
        int64_t dist = 0;
        memcpy(&dist, (const void*)(uintptr_t)a3, sizeof(dist));
        const int64_t base = a4 == 0u ? 0 : (a4 == 1u ? h->pos : g_fk_files[h->file].size);
        if (base + dist < 0)
            return FK_FAIL;
        h->pos = base + dist;
        memcpy((void*)(uintptr_t)a3, &h->pos, sizeof(h->pos));
        return 0;
    }
    case 143u: /* SYS_FILE_UNLINK */
    {
        path = fk_path(a1, a2);
        if (!path)
            return FK_STATUS_INVALID;
        const int file = fk_find(path);
        if (file < 0)
            return FK_STATUS_NOT_FOUND;
        g_fk_files[file].used = 0;
        return 0;
    }
    case 144u: /* SYS_FILE_RENAME */
    {
        path = fk_path(a1, a2);
        const char* dst = fk_path(a3, a4);
        if (!path || !dst)
            return FK_STATUS_INVALID;
        const int file = fk_find(path);
        if (file < 0 || !fk_on_volume(dst) || fk_find(dst) >= 0)
            return FK_STATUS_COLLISION;
        memset(g_fk_files[file].path, 0, sizeof(g_fk_files[file].path));
        strncpy(g_fk_files[file].path, dst, sizeof(g_fk_files[file].path) - 1);
        return 0;
    }
    case 151u: /* SYS_FILE_QUERY_ATTRIBUTES */
    {
        if (a4 < 56u || a3 == 0u)
            return FK_STATUS_INVALID;
        path = fk_path(a1, a2);
        if (!path)
            return FK_STATUS_INVALID;
        const int file = fk_find(path);
        if (file < 0)
            return FK_STATUS_NOT_FOUND;
        unsigned char* out = (unsigned char*)(uintptr_t)a3;
        memset(out, 0, 56);
        const uint64_t size = (uint64_t)g_fk_files[file].size;
        const uint32_t attrs = g_fk_files[file].read_only ? 0x01u : 0x80u;
        memcpy(out + 40, &size, sizeof(size));
        memcpy(out + 48, &attrs, sizeof(attrs));
        return 0;
    }
    default:
        return 0;
    }
}

#endif
