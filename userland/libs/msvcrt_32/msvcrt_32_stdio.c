/*
 * userland/libs/msvcrt_32/msvcrt_32_stdio.c
 *
 * Unbuffered stdio file I/O for the i386 (PE32) msvcrt.dll companion,
 * backed by the kernel file-I/O syscalls:
 *   SYS_WRITE       = 2   (stdout / stderr via _iob[1..2])
 *   SYS_FILE_OPEN   = 20
 *   SYS_FILE_READ   = 21
 *   SYS_FILE_CLOSE  = 22
 *   SYS_FILE_SEEK   = 23
 *   SYS_FILE_FSTAT  = 24
 *   SYS_FILE_WRITE  = 43
 *   SYS_FILE_CREATE = 44
 *
 * __cdecl throughout, matching the rest of msvcrt.
 */

#include "../common/duet32_syscall.h"
#include "msvcrt_32_stdio.h"

typedef unsigned int size_t;

#define SYS_WRITE 2
#define SYS_FILE_OPEN 20
#define SYS_FILE_READ 21
#define SYS_FILE_CLOSE 22
#define SYS_FILE_SEEK 23
#define SYS_FILE_FSTAT 24
#define SYS_FILE_WRITE 43
#define SYS_FILE_CREATE 44
#define SYS_FILE_TRUNCATE 232

/* Defined in msvcrt_32.c. */
extern struct _msvcrt_iobuf _iob[3];
void* malloc(size_t sz);
void free(void* p);

static int s_std_eof[3];
static int s_std_err[3];

static int msvcrt32_is_std(const void* f)
{
    const char* base = (const char*)&_iob[0];
    const char* p = (const char*)f;
    return p >= base && p < base + sizeof(_iob);
}

static int msvcrt32_std_idx(const void* f)
{
    const long delta = (long)((const char*)f - (const char*)&_iob[0]);
    int idx = (int)(delta / (long)sizeof(struct _msvcrt_iobuf));
    if (idx < 0)
        idx = 0;
    if (idx > 2)
        idx = 2;
    return idx;
}

__declspec(dllexport) void* fopen(const char* path, const char* mode)
{
    const int mode_kind = msvcrt32_parse_mode(mode);
    if (mode_kind == MSVCRT32_MODE_INVALID)
        return (void*)0;

    char norm[DUET_KERNEL_PATH_CAP];
    const int len = msvcrt32_kernel_path(path, norm, (int*)0);
    if (len == 0)
        return (void*)0;

    unsigned h = 0xFFFFFFFFu;
    if (mode_kind == MSVCRT32_MODE_READ)
    {
        h = (unsigned)duet_syscall2(SYS_FILE_OPEN, (unsigned)(unsigned long)norm, (unsigned)len);
    }
    else if (mode_kind == MSVCRT32_MODE_WRITE)
    {
        /* "w" truncates: create the file if it is new, otherwise open the
         * existing one and cut it to zero length (SYS_FILE_TRUNCATE) so no
         * old trailing bytes survive. A file that cannot be truncated
         * (read-only backing) fails the fopen, as on Windows. */
        h = (unsigned)duet_syscall4(SYS_FILE_CREATE, (unsigned)(unsigned long)norm, (unsigned)len, 0u, 0u);
        if (!msvcrt32_is_file_handle(h))
        {
            h = (unsigned)duet_syscall2(SYS_FILE_OPEN, (unsigned)(unsigned long)norm, (unsigned)len);
            if (msvcrt32_is_file_handle(h) && duet_syscall2(SYS_FILE_TRUNCATE, h, 0u) != 0)
            {
                (void)duet_syscall1(SYS_FILE_CLOSE, h);
                return (void*)0;
            }
        }
    }
    else
    {
        h = (unsigned)duet_syscall2(SYS_FILE_OPEN, (unsigned)(unsigned long)norm, (unsigned)len);
        if (msvcrt32_is_file_handle(h))
        {
            unsigned sz_pair[2] = {0u, 0u};
            if (duet_syscall2(SYS_FILE_FSTAT, h, (unsigned)(unsigned long)sz_pair) != 0 || sz_pair[1] != 0u ||
                sz_pair[0] > 0x7FFFFFFFu)
            {
                (void)duet_syscall1(SYS_FILE_CLOSE, h);
                return (void*)0;
            }
            if (duet_syscall3(SYS_FILE_SEEK, h, sz_pair[0], 0u) < 0)
            {
                (void)duet_syscall1(SYS_FILE_CLOSE, h);
                return (void*)0;
            }
        }
        else
        {
            h = (unsigned)duet_syscall4(SYS_FILE_CREATE, (unsigned)(unsigned long)norm, (unsigned)len, 0u, 0u);
        }
    }

    if (!msvcrt32_is_file_handle(h))
        return (void*)0;

    DUET32_FILE* f = (DUET32_FILE*)malloc(sizeof(DUET32_FILE));
    if (!f)
    {
        /* Close the kernel handle on OOM so the handle slot is never leaked. */
        (void)duet_syscall1(SYS_FILE_CLOSE, h);
        return (void*)0;
    }
    f->handle = h;
    f->eof = 0;
    f->err = 0;
    return f;
}

__declspec(dllexport) int fclose(void* fp)
{
    if (!fp)
        return -1;
    if (msvcrt32_is_std(fp))
        return 0;
    DUET32_FILE* f = (DUET32_FILE*)fp;
    if (msvcrt32_is_file_handle(f->handle))
        (void)duet_syscall1(SYS_FILE_CLOSE, f->handle);
    f->handle = 0u;
    free(f);
    return 0;
}

__declspec(dllexport) size_t fread(void* buf, size_t sz, size_t n, void* fp)
{
    if (!fp || !buf || sz == 0u || n == 0u)
        return 0u;
    if (sz > (size_t)-1 / n)
        return 0u;
    if (msvcrt32_is_std(fp))
    {
        s_std_eof[msvcrt32_std_idx(fp)] = 1;
        return 0u;
    }
    DUET32_FILE* f = (DUET32_FILE*)fp;
    if (!msvcrt32_is_file_handle(f->handle))
    {
        f->err = 1;
        return 0u;
    }
    const size_t total = sz * n;
    size_t got = 0u;
    while (got < total)
    {
        const int rv = duet_syscall3(SYS_FILE_READ, f->handle, (unsigned)(unsigned long)((unsigned char*)buf + got),
                                     (unsigned)(total - got));
        if (rv < 0)
        {
            f->err = 1;
            break;
        }
        if (rv == 0)
        {
            f->eof = 1;
            break;
        }
        got += (size_t)rv;
    }
    return got / sz;
}

__declspec(dllexport) size_t fwrite(const void* buf, size_t sz, size_t n, void* fp)
{
    if (!fp || !buf || sz == 0u || n == 0u)
        return 0u;
    if (sz > (size_t)-1 / n)
        return 0u;
    const size_t total = sz * n;
    if (msvcrt32_is_std(fp))
    {
        const int idx = msvcrt32_std_idx(fp);
        if (idx == 0)
            return 0u;
        size_t wrote = 0u;
        while (wrote < total)
        {
            const int rv = duet_syscall3(SYS_WRITE, 1u, (unsigned)(unsigned long)((const unsigned char*)buf + wrote),
                                         (unsigned)(total - wrote));
            if (rv <= 0)
            {
                s_std_err[idx] = 1;
                break;
            }
            wrote += (size_t)rv;
        }
        return wrote / sz;
    }
    DUET32_FILE* f = (DUET32_FILE*)fp;
    if (!msvcrt32_is_file_handle(f->handle))
    {
        f->err = 1;
        return 0u;
    }
    size_t wrote = 0u;
    while (wrote < total)
    {
        const int rv =
            duet_syscall3(SYS_FILE_WRITE, f->handle, (unsigned)(unsigned long)((const unsigned char*)buf + wrote),
                          (unsigned)(total - wrote));
        if (rv <= 0)
        {
            f->err = 1;
            break;
        }
        wrote += (size_t)rv;
    }
    return wrote / sz;
}

__declspec(dllexport) int fseek(void* fp, long off, int whence)
{
    if (!fp || msvcrt32_is_std(fp))
        return -1;
    DUET32_FILE* f = (DUET32_FILE*)fp;
    if (!msvcrt32_is_file_handle(f->handle))
        return -1;

    long long anchor = 0;
    if (whence == 1)
    {
        const int cur = duet_syscall3(SYS_FILE_SEEK, f->handle, 0u, 1u);
        if (cur < 0)
            return -1;
        anchor = (long long)(unsigned)cur;
    }
    else if (whence == 2)
    {
        /* Stage u64 size as two 32-bit words — avoids 8-byte stack realignment. */
        unsigned sz_pair[2] = {0u, 0u};
        if (duet_syscall2(SYS_FILE_FSTAT, f->handle, (unsigned)(unsigned long)sz_pair) != 0)
            return -1;
        if (sz_pair[1] != 0u)
            return -1;
        anchor = (long long)sz_pair[0];
    }

    unsigned target = 0u;
    unsigned target_whence = 0u;
    if (!msvcrt32_resolve_seek(anchor, (long long)off, whence, &target, &target_whence))
        return -1;
    if (duet_syscall3(SYS_FILE_SEEK, f->handle, target, target_whence) < 0)
        return -1;
    f->eof = 0;
    return 0;
}

__declspec(dllexport) long ftell(void* fp)
{
    if (!fp || msvcrt32_is_std(fp))
        return -1L;
    DUET32_FILE* f = (DUET32_FILE*)fp;
    if (!msvcrt32_is_file_handle(f->handle))
        return -1L;
    const int cur = duet_syscall3(SYS_FILE_SEEK, f->handle, 0u, 1u);
    return cur < 0 ? -1L : (long)cur;
}

__declspec(dllexport) void rewind(void* fp)
{
    if (!fp || msvcrt32_is_std(fp))
        return;
    DUET32_FILE* f = (DUET32_FILE*)fp;
    if (fseek(fp, 0L, 0) == 0)
    {
        f->eof = 0;
        f->err = 0;
    }
}

__declspec(dllexport) char* fgets(char* buf, int n, void* fp)
{
    if (!buf || n <= 0 || !fp)
        return (char*)0;
    if (n == 1)
    {
        buf[0] = '\0';
        return buf;
    }
    int i = 0;
    while (i < n - 1)
    {
        char c = 0;
        if (fread(&c, 1u, 1u, fp) == 0u)
            break;
        buf[i++] = c;
        if (c == '\n')
            break;
    }
    if (i == 0)
        return (char*)0;
    buf[i] = '\0';
    return buf;
}

__declspec(dllexport) int fputs(const char* s, void* fp)
{
    if (!s || !fp)
        return -1;
    size_t len = 0u;
    while (s[len])
        ++len;
    if (len == 0u)
        return 0;
    return fwrite(s, 1u, len, fp) == len ? 0 : -1;
}

__declspec(dllexport) int fgetc(void* fp)
{
    unsigned char c = 0u;
    return fread(&c, 1u, 1u, fp) == 1u ? (int)c : -1;
}

__declspec(dllexport) int fputc(int c, void* fp)
{
    const unsigned char b = (unsigned char)c;
    return fwrite(&b, 1u, 1u, fp) == 1u ? (int)b : -1;
}

__declspec(dllexport) int fflush(void* fp)
{
    (void)fp;
    return 0;
}

__declspec(dllexport) int feof(void* fp)
{
    if (!fp)
        return 1;
    if (msvcrt32_is_std(fp))
        return s_std_eof[msvcrt32_std_idx(fp)];
    return ((const DUET32_FILE*)fp)->eof;
}

__declspec(dllexport) int ferror(void* fp)
{
    if (!fp)
        return 1;
    if (msvcrt32_is_std(fp))
        return s_std_err[msvcrt32_std_idx(fp)];
    return ((const DUET32_FILE*)fp)->err;
}
