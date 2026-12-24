/*
 * userland/libs/common/duet_version_file.h
 *
 * What the 64-bit and the i386 version.dll share above the parser: open the
 * named file, find or load its version resource, set the last error. The
 * includer defines DUET_FILE_SYSCALL (see duet_file_read.h) first.
 *
 * GAP: the DLLs built into DuetOS (kernel32.dll and the rest) are not files,
 * so a program that asks for their version is told "file not found" - revisit
 * when they get a place in the file system.
 */

#ifndef DUETOS_COMMON_DUET_VERSION_FILE_H
#define DUETOS_COMMON_DUET_VERSION_FILE_H

#include "duet_file_read.h"
#include "duet_version_info.h"

#define DUET_VER_ERROR_FILE_NOT_FOUND 2u
#define DUET_VER_ERROR_INVALID_PARAMETER 87u
#define DUET_VER_ERROR_RESOURCE_TYPE_NOT_FOUND 1813u

static void duet_ver_set_error(unsigned code)
{
    (void)DUET_FILE_SYSCALL(10 /* SYS_SETLASTERROR */, code, 0u, 0u, 0u);
}

static int duet_ver_read_handle(void* ctx, duet_ver_u32 at, void* dst, duet_ver_u32 n)
{
    return duet_file_read_at(*(const long long*)ctx, at, dst, n);
}

/* dst == 0: the buffer size the file needs. Otherwise fills dst (cap bytes) and
 * returns 1. 0 with the last error set on failure. Takes the handle over. */
static unsigned duet_ver_from_handle(long long h, void* dst, unsigned cap)
{
    if (h == -1)
    {
        duet_ver_set_error(DUET_VER_ERROR_FILE_NOT_FOUND);
        return 0;
    }
    const long long size = duet_file_size(h);
    /* duet_file_read_at reaches the first 2 GiB; a PE file cannot be larger. */
    const DuetVerFile f = {duet_ver_read_handle, &h,
                           size < 0 ? 0u : (size > 0x7FFFFFFFLL ? 0x7FFFFFFFu : (unsigned)size)};
    duet_ver_u32 at = 0;
    duet_ver_u32 len = 0;
    unsigned result = 0;
    if (dst)
        result = duet_ver_load(&f, dst, cap) == DUET_VER_OK;
    else if (duet_ver_find(&f, &at, &len) == DUET_VER_OK)
        result = duet_ver_buffer_size(len);
    duet_file_close(h);
    if (!result)
        duet_ver_set_error(DUET_VER_ERROR_RESOURCE_TYPE_NOT_FOUND);
    return result;
}

static unsigned duet_ver_size(long long h, unsigned* handle_out)
{
    if (handle_out)
        *handle_out = 0;
    return duet_ver_from_handle(h, (void*)0, 0u);
}

static int duet_ver_fill(long long h, void* dst, unsigned cap)
{
    if (dst)
        return duet_ver_from_handle(h, dst, cap) != 0u;
    if (h != -1)
        duet_file_close(h);
    duet_ver_set_error(DUET_VER_ERROR_INVALID_PARAMETER);
    return 0;
}

static int duet_ver_query_checked(const void* block, const void* path, int wide, void** out, unsigned* len)
{
    unsigned ignored = 0;
    if (!len)
        len = &ignored;
    *len = 0;
    if (!out)
        return 0;
    *out = (void*)0;
    if (!block || !path)
        return 0;
    if (duet_ver_query(block, path, wide, !wide, out, len))
        return 1;
    *out = (void*)0;
    *len = 0;
    duet_ver_set_error(DUET_VER_ERROR_RESOURCE_TYPE_NOT_FOUND);
    return 0;
}

#endif /* DUETOS_COMMON_DUET_VERSION_FILE_H */
