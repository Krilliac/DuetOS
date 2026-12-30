/*
 * userland/libs/common/duet_file_read.h
 *
 * Read-only file access for freestanding DLLs that must look into a file the
 * caller names (images, version resources) and cannot import kernel32. Names
 * follow the rules of CreateFile (duet_win32_path.h). The kernel checks the
 * caller's file capability on every open.
 *
 * The includer defines DUET_FILE_SYSCALL(nr, a1, a2, a3, a4), returning the
 * raw result, before including this. No allocation, no global state; every
 * function may run on any thread. DUET_FILE_PTR gives a pointer argument its
 * own width, so the same code serves the 64-bit and the i386 DLLs.
 */

#ifndef DUETOS_COMMON_DUET_FILE_READ_H
#define DUETOS_COMMON_DUET_FILE_READ_H

#include "../kernel32/kernel32_wpath.h"
#include "duet_win32_path.h"

#define DUET_FILE_PTR(p) ((__UINTPTR_TYPE__)(p))

/* Open for reading, sharing everything. A handle, or -1. */
static long long duet_file_open_a(const char* name)
{
    char path[DUET_KERNEL_PATH_CAP];
    unsigned len = 0;
    if (duet_resolve_process_path(name, path, (int*)0) != 0u)
        return -1;
    while (path[len])
        ++len;
    /* SYS_FILE_OPEN with the access (bit 31) and share (bit 30) arguments: GENERIC_READ, share all. */
    return DUET_FILE_SYSCALL(20, DUET_FILE_PTR(path), len | 0xC0000000u, 0x80000000u, 7u);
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
