/*
 * userland/libs/common/duet_file_read.h
 *
 * Read-only file access for freestanding DLLs that must look into a file the
 * caller names (images, version resources) and cannot import kernel32. The
 * path rules are those of kernel32's CreateFileA for OPEN_EXISTING: "\\?\" is
 * dropped, "C:" is the root, another drive letter is "/disk/N", '\' is '/',
 * and a name the root does not have is tried on "/disk/0". The kernel checks
 * the caller's file capability on every open.
 *
 * The includer defines DUET_FILE_SYSCALL(nr, a1, a2, a3, a4), returning the
 * raw result, before including this. No allocation, no global state; every
 * function may run on any thread. DUET_FILE_PTR gives a pointer argument its
 * own width, so the same code serves the 64-bit and the i386 DLLs.
 */

#ifndef DUETOS_COMMON_DUET_FILE_READ_H
#define DUETOS_COMMON_DUET_FILE_READ_H

#include "../kernel32/kernel32_wpath.h"

#define DUET_FILE_PTR(p) ((__UINTPTR_TYPE__)(p))
#define DUET_FILE_PATH_MAX 300

/* Append one path component to out[0..*len), honouring "." and "..".
 * Nothing below `base` is ever removed. 0 when the result does not fit. */
static int duet_file_push(char* out, int* len, int base, int absolute, const char* part, int n)
{
    if (n == 0 || (n == 1 && part[0] == '.'))
        return 1;
    if (n == 2 && part[0] == '.' && part[1] == '.')
    {
        int cut = *len;
        while (cut > base && out[cut - 1] != '/')
            --cut;
        const int last = cut; /* start of the last component */
        const int is_up = *len - last == 2 && out[last] == '.' && out[last + 1] == '.';
        if (*len > base && !is_up)
        {
            *len = last > base ? last - 1 : base;
            return 1;
        }
        if (absolute)
            return 1; /* the parent of the root is the root */
    }
    if (*len + n + 2 > DUET_FILE_PATH_MAX)
        return 0;
    if (*len > 0 || absolute)
        out[(*len)++] = '/';
    for (int i = 0; i < n; ++i)
        out[(*len)++] = part[i];
    return 1;
}

/* Kernel path of `raw` in out (DUET_FILE_PATH_MAX bytes); its length, or -1.
 * on_disk != 0 puts a path without a foreign drive letter below /disk/0. */
static int duet_file_kernel_path(const char* raw, int on_disk, char* out, int* foreign_drive)
{
    int len = 0;
    int absolute = 0;
    *foreign_drive = 0;
    if ((raw[0] == '\\' || raw[0] == '/') && (raw[1] == '\\' || raw[1] == '/') && raw[2] == '?' &&
        (raw[3] == '\\' || raw[3] == '/'))
        raw += 4;
    int drive = 0;
    const char d = (raw[0] >= 'a' && raw[0] <= 'z') ? (char)(raw[0] - 'a' + 'A') : raw[0];
    if (d >= 'A' && d <= 'Z' && raw[1] == ':')
    {
        drive = d;
        raw += 2;
    }
    if (drive != 0 && drive != 'C')
    {
        const int idx = (drive < 'C' || drive == 'X') ? 0 : drive - 'C';
        *foreign_drive = 1;
        on_disk = idx;
    }
    else
    {
        on_disk = on_disk ? 0 : -1;
    }
    if (on_disk >= 0)
    {
        char num[2] = {(char)('0' + on_disk / 10), (char)('0' + on_disk % 10)};
        absolute = 1;
        (void)duet_file_push(out, &len, 0, 1, "disk", 4);
        (void)duet_file_push(out, &len, 0, 1, on_disk >= 10 ? num : num + 1, on_disk >= 10 ? 2 : 1);
    }
    else if (raw[0] == '\\' || raw[0] == '/')
    {
        absolute = 1;
    }
    const int base = len;
    while (*raw)
    {
        int n = 0;
        while (raw[n] && raw[n] != '\\' && raw[n] != '/')
            ++n;
        if (!duet_file_push(out, &len, base, absolute, raw, n))
            return -1;
        raw += n + (raw[n] ? 1 : 0);
    }
    out[len] = '\0';
    return len;
}

/* Open for reading, sharing everything. A handle, or -1. */
static long long duet_file_open_a(const char* name)
{
    if (!name || !name[0])
        return -1;
    for (int on_disk = 0; on_disk < 2; ++on_disk)
    {
        char path[DUET_FILE_PATH_MAX];
        int foreign = 0;
        const int len = duet_file_kernel_path(name, on_disk, path, &foreign);
        if (len <= 0)
            return -1;
        /* SYS_FILE_OPEN with the access (bit 31) and share (bit 30) arguments: GENERIC_READ, share all. */
        const long long h = DUET_FILE_SYSCALL(20, DUET_FILE_PTR(path), (unsigned)len | 0xC0000000u, 0x80000000u, 7u);
        if (h != -1)
            return h;
        if (foreign)
            break;
    }
    return -1;
}

static long long duet_file_open_w(const unsigned short* name)
{
    char narrow[256];
    if (!name || Win32WidePathToNarrow(name, narrow, (int)sizeof(narrow)) < 0)
        return -1;
    return duet_file_open_a(narrow);
}

static void duet_file_close(long long h)
{
    (void)DUET_FILE_SYSCALL(22, (unsigned)h, 0u, 0u, 0u);
}

/* Size in bytes, or -1. */
static long long duet_file_size(long long h)
{
    unsigned long long size = 0;
    if (DUET_FILE_SYSCALL(24, (unsigned)h, DUET_FILE_PTR(&size), 0u, 0u) != 0 || size > 0x7FFFFFFFFFFFFFFFULL)
        return -1;
    return (long long)size;
}

/* Read exactly n bytes at offset `at` (below 2 GiB). 1 / 0. */
static int duet_file_read_at(long long h, unsigned at, void* dst, unsigned n)
{
    if (at > 0x7FFFFFFFu || n > 0x7FFFFFFFu - at)
        return 0;
    if (DUET_FILE_SYSCALL(23, (unsigned)h, at, 0u, 0u) != (long long)at)
        return 0;
    unsigned char* p = (unsigned char*)dst;
    while (n)
    {
        const long long got = DUET_FILE_SYSCALL(21, (unsigned)h, DUET_FILE_PTR(p), n, 0u);
        if (got <= 0 || got > (long long)n)
            return 0;
        p += got;
        n -= (unsigned)got;
    }
    return 1;
}

#endif /* DUETOS_COMMON_DUET_FILE_READ_H */
