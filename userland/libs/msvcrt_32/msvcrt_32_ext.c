/*
 * userland/libs/msvcrt_32/msvcrt_32_ext.c
 *
 * Extended i386 msvcrt.dll exports required by real 32-bit Windows
 * utilities (SysWOW64/sort.exe, zipalign.exe, SysWOW64/winver.exe):
 * POSIX fd I/O (_open/_read/_write/_close/_lseeki64/_telli64/_fstati64),
 * qsort/bsearch, printf/fprintf/sprintf/vsnprintf, strtol/strtoul/strtod,
 * time/strftime/mktime/localtime/signal, ctype, and collation helpers.
 */

#include <stdarg.h>

#include "../common/duet32_syscall.h"
#include "../common/crt_strftime.h"
#include "../common/duet_strtod.h"
#include "msvcrt_32_float_fmt.h"
#include "msvcrt_32_stdio.h"

int _fltused = 0;

typedef unsigned int size_t;
typedef unsigned short wchar_t16;
typedef unsigned int ULONG;
typedef long time_t32;

/* Width of a pointer argument to a syscall. 32 bits on i386; the host test
 * widens it so the fake kernel can dereference 64-bit host pointers. */
#ifdef DUETOS_MSVCRT32_HOST_TEST
typedef unsigned long long m32_uarg_t;
#else
typedef unsigned int m32_uarg_t;
#endif

/* Implemented in msvcrt_32.c / msvcrt_32_stdio.c */
void* malloc(size_t sz);
void* memcpy(void* dst, const void* src, size_t n);
void* memset(void* dst, int v, size_t n);
size_t strlen(const char* s);
int _stricmp(const char* a, const char* b);
int _wcsicmp(const wchar_t16* a, const wchar_t16* b);
char* strchr(const char* s, int c);
size_t fwrite(const void* buf, size_t sz, size_t n, void* fp);
int fputc(int c, void* fp);
int fgetc(void* fp);
void* __iob_func(void);
int* _errno(void);

/* ------------------------------------------------------------------
 * Low-level POSIX fd table (_open / _read / _write / _close / _lseeki64)
 * ------------------------------------------------------------------ */

static unsigned g_m32_fds[32] = {0, 0, 0};

static int m32_has_disk_prefix(const char* p)
{
    return p[0] == '/' && p[1] == 'd' && p[2] == 'i' && p[3] == 's' && p[4] == 'k' && p[5] == '/';
}

static size_t m32_build_disk0_fallback(const char* kpath, char* out, size_t cap)
{
    static const char kPfx[] = "/disk/0";
    size_t j = 0u;
    for (size_t k = 0u; kPfx[k] != '\0'; ++k)
    {
        if (j + 1u >= cap)
            return 0u;
        out[j++] = kPfx[k];
    }
    if (kpath[0] != '/')
    {
        if (j + 1u >= cap)
            return 0u;
        out[j++] = '/';
    }
    for (size_t i = 0u; kpath[i] != '\0'; ++i)
    {
        if (j + 1u >= cap)
            return 0u;
        out[j++] = kpath[i];
    }
    out[j] = '\0';
    return j;
}

static long long m32_seek64_handle(unsigned handle, long long offset, int origin)
{
    if (origin < 0 || origin > 2)
        return -1LL;
    long long io = offset;
    const int rc = duet_syscall4(240 /* SYS_WIN32_EXT_OP */, 1u /* FileSeek64 */, handle,
                                 (m32_uarg_t)(unsigned long)&io, (ULONG)origin);
    return rc == 0 ? io : -1LL;
}

/* Creates (when asked) or opens one spelling of a name. */
static int m32_open_at(const char* kpath, size_t len, int create, int* created)
{
    int h = -1;
    if (create)
    {
        h = duet_syscall4(44 /* SYS_FILE_CREATE */, (m32_uarg_t)(unsigned long)kpath, (ULONG)len, 0u, 0u);
        *created = h >= 0;
    }
    if (h < 0)
        h = duet_syscall2(20 /* SYS_FILE_OPEN */, (m32_uarg_t)(unsigned long)kpath, (ULONG)len);
    return h;
}

__declspec(dllexport) int _open(const char* path, int oflag, ...)
{
    char kpath[256];
    const int klen = msvcrt32_normalize_path(path, kpath, (int)sizeof(kpath));
    if (klen <= 0)
    {
        *_errno() = 2; /* ENOENT */
        return -1;
    }

    const int create = (oflag & 0x0100) != 0; /* _O_CREAT */
    int created = 0;
    int h = m32_open_at(kpath, (size_t)klen, create, &created);
    if (h < 0 && !m32_has_disk_prefix(kpath))
    {
        char full[264];
        const size_t flen = m32_build_disk0_fallback(kpath, full, sizeof(full));
        if (flen > 0u)
            h = m32_open_at(full, flen, create, &created);
    }
    if (h < 0)
    {
        *_errno() = 2;
        return -1;
    }
    if (!created && create && (oflag & 0x0400) != 0) /* _O_EXCL */
    {
        duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);
        *_errno() = 17; /* EEXIST */
        return -1;
    }
    /* _O_TRUNC, only with write access. */
    if (!created && (oflag & 0x0200) != 0 && (oflag & 0x0003) != 0 &&
        duet_syscall2(232 /* SYS_FILE_TRUNCATE */, (unsigned)h, 0u) != 0)
    {
        duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);
        *_errno() = 13; /* EACCES */
        return -1;
    }
    for (int fd = 3; fd < 32; ++fd)
    {
        if (g_m32_fds[fd] == 0)
        {
            g_m32_fds[fd] = (unsigned)h;
            /* GAP: _O_APPEND positions at end-of-file once, not before every write
             * -- revisit when the kernel has an append mode for a handle. */
            if ((oflag & 0x0008) != 0)
                (void)m32_seek64_handle((unsigned)h, 0, 2);
            return fd;
        }
    }
    duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);
    *_errno() = 24; /* EMFILE */
    return -1;
}

/* The kernel moves at most this many bytes per read or write call. */
#define M32_IO_CHUNK 4096u

/* SYS_WRITE (2) or SYS_FILE_WRITE (43) until all of `cnt` is taken. */
static int m32_write_all(int nr, unsigned target, const void* buf, unsigned cnt)
{
    unsigned done = 0;
    while (done < cnt)
    {
        const int rv =
            duet_syscall3(nr, target, (m32_uarg_t)(unsigned long)((const unsigned char*)buf + done), cnt - done);
        if (rv <= 0)
            return done > 0 ? (int)done : rv;
        done += (unsigned)rv;
    }
    return (int)done;
}

/* Kind of the handle as SYS_WIN32_EXT_OP op 15 reports it; see _read. */
#define M32_FILE_TYPE_DISK 1u

__declspec(dllexport) int _read(int fd, void* buf, unsigned cnt)
{
    if (fd < 0 || fd >= 32 || !buf)
        return -1;
    if (fd == 0)
        return 0;
    if (g_m32_fds[fd] == 0)
        return -1;
    int is_disk = 0;
    unsigned done = 0;
    while (done < cnt)
    {
        const unsigned want = cnt - done < M32_IO_CHUNK ? cnt - done : M32_IO_CHUNK;
        const int rv = duet_syscall3(21 /* SYS_FILE_READ */, g_m32_fds[fd],
                                     (m32_uarg_t)(unsigned long)((unsigned char*)buf + done), want);
        if (rv < 0)
            return done > 0 ? (int)done : rv;
        done += (unsigned)rv;
        /* Short: end of file, or all a stream had. */
        if ((unsigned)rv < want)
            break;
        /* A whole chunk: a file may have more, but a pipe or terminal that is
         * empty now would make the next read wait for the other side. */
        if (done < cnt && !is_disk)
        {
            unsigned state[4] = {0u, 0u, 0u, 0u}; /* kind, flags, bytes waiting, bytes copied */
            if (duet_syscall5(240 /* SYS_WIN32_EXT_OP */, 15u /* PipeState */, g_m32_fds[fd],
                              (m32_uarg_t)(unsigned long)state, 0u, 0u) != 0)
                break;
            is_disk = state[0] == M32_FILE_TYPE_DISK;
            if (!is_disk && state[2] == 0u)
                break;
        }
    }
    return (int)done;
}

__declspec(dllexport) int _write(int fd, const void* buf, unsigned cnt)
{
    if (fd < 0 || fd >= 32 || !buf)
        return -1;
    if (fd == 1 || fd == 2)
        return m32_write_all(2 /* SYS_WRITE */, 1u, buf, cnt);
    if (g_m32_fds[fd] == 0)
        return -1;
    return m32_write_all(43 /* SYS_FILE_WRITE */, g_m32_fds[fd], buf, cnt);
}

__declspec(dllexport) int _close(int fd)
{
    if (fd < 3 || fd >= 32 || g_m32_fds[fd] == 0)
        return -1;
    duet_syscall1(22 /* SYS_FILE_CLOSE */, g_m32_fds[fd]);
    g_m32_fds[fd] = 0;
    return 0;
}

/* SYS_FILE_SEEK sees an i386 offset zero-extended and only 32 bits wide, so
 * every seek goes through the 64-bit operation. */
__declspec(dllexport) long long _lseeki64(int fd, long long offset, int origin)
{
    if (fd < 3 || fd >= 32 || g_m32_fds[fd] == 0)
        return -1LL;
    return m32_seek64_handle(g_m32_fds[fd], offset, origin);
}

__declspec(dllexport) long _lseek(int fd, long offset, int origin)
{
    const long long pos = _lseeki64(fd, offset, origin);
    return (pos < 0 || pos > 0x7FFFFFFFLL) ? -1L : (long)pos;
}

__declspec(dllexport) long long _telli64(int fd)
{
    return _lseeki64(fd, 0, 1 /* SEEK_CUR */);
}

/* msvcrt's _fstati64 fills struct _stat32i64 (48 bytes): st_mode@6,
 * st_nlink@8, 64-bit st_size@24. */
__declspec(dllexport) int _fstati64(int fd, void* st)
{
    if (!st || fd < 0 || fd >= 32)
        return -1;
    unsigned sz_pair[2] = {0u, 0u};
    unsigned short mode = 0x21B6u; /* _S_IFCHR */
    if (fd >= 3)
    {
        if (g_m32_fds[fd] == 0 ||
            duet_syscall2(24 /* SYS_FILE_FSTAT */, g_m32_fds[fd], (m32_uarg_t)(unsigned long)sz_pair) != 0)
            return -1;
        mode = 0x81B6u; /* _S_IFREG */
    }
    memset(st, 0, 48);
    *(unsigned short*)((unsigned char*)st + 6) = mode;
    *(unsigned short*)((unsigned char*)st + 8) = 1u;
    *(unsigned*)((unsigned char*)st + 24) = sz_pair[0];
    *(unsigned*)((unsigned char*)st + 28) = sz_pair[1];
    return 0;
}

__declspec(dllexport) int _fstat(int fd, void* st)
{
    if (!st || fd < 0 || fd >= 32)
        return -1;
    memset(st, 0, 36);
    if (fd >= 3 && g_m32_fds[fd] != 0)
    {
        unsigned sz_pair[2] = {0u, 0u};
        (void)duet_syscall2(24 /* SYS_FILE_FSTAT */, g_m32_fds[fd], (m32_uarg_t)(unsigned long)sz_pair);
        *(unsigned short*)((unsigned char*)st + 6) = 0x81B6u;
        *(unsigned*)((unsigned char*)st + 20) = sz_pair[0];
    }
    else
    {
        *(unsigned short*)((unsigned char*)st + 6) = 0x21B6u;
    }
    return 0;
}

/* FILE_NETWORK_OPEN_INFORMATION for `path`, retried under /disk/0 when the
 * name carries no volume. 0 on success. */
static int m32_query_path(const char* path, unsigned char info[56])
{
    char kpath[256];
    const int klen = msvcrt32_normalize_path(path, kpath, (int)sizeof(kpath));
    if (klen <= 0)
        return -1;
    if (duet_syscall4(151 /* SYS_FILE_QUERY_ATTRIBUTES */, (m32_uarg_t)(unsigned long)kpath, (ULONG)klen,
                      (m32_uarg_t)(unsigned long)info, 56u) == 0)
        return 0;
    if (!m32_has_disk_prefix(kpath))
    {
        char full[264];
        const size_t flen = m32_build_disk0_fallback(kpath, full, sizeof(full));
        if (flen > 0u && duet_syscall4(151 /* SYS_FILE_QUERY_ATTRIBUTES */, (m32_uarg_t)(unsigned long)full,
                                       (ULONG)flen, (m32_uarg_t)(unsigned long)info, 56u) == 0)
            return 0;
    }
    return -1;
}

/* struct _stat32 (36 bytes): st_mode@6, st_nlink@8, 32-bit st_size@20. */
__declspec(dllexport) int _stat(const char* path, void* st)
{
    unsigned char info[56];
    if (!path || !st || m32_query_path(path, info) != 0)
        return -1;
    unsigned long long size = 0;
    unsigned attrs = 0;
    memcpy(&size, info + 40, sizeof(size));
    memcpy(&attrs, info + 48, sizeof(attrs));
    if (size > 0x7FFFFFFFULL)
        return -1;
    unsigned short mode = 0x81B6u;
    if ((attrs & 0x10u) != 0u)
        mode = 0x41FFu; /* _S_IFDIR */
    else if ((attrs & 0x01u) != 0u)
        mode = 0x8124u; /* read-only */
    memset(st, 0, 36);
    *(unsigned short*)((unsigned char*)st + 6) = mode;
    *(unsigned short*)((unsigned char*)st + 8) = 1u;
    *(unsigned*)((unsigned char*)st + 20) = (unsigned)size;
    return 0;
}

__declspec(dllexport) int _isatty(int fd)
{
    return (fd >= 0 && fd <= 2) ? 1 : 0;
}
__declspec(dllexport) int _setmode(int fd, int mode)
{
    (void)fd;
    return mode;
}
__declspec(dllexport) int _fileno(void* fp)
{
    unsigned char* iob = (unsigned char*)__iob_func();
    if (fp == (void*)(iob + 0))
        return 0;
    if (fp == (void*)(iob + 32))
        return 1;
    if (fp == (void*)(iob + 64))
        return 2;
    return 3;
}

/* ------------------------------------------------------------------
 * Sorting, searching, ctype, strings, collation
 * ------------------------------------------------------------------ */

static void m32_swap(unsigned char* a, unsigned char* b, size_t sz)
{
    for (size_t i = 0; i < sz; ++i)
    {
        unsigned char t = a[i];
        a[i] = b[i];
        b[i] = t;
    }
}

__declspec(dllexport) void qsort(void* base, size_t nmemb, size_t size, int(__cdecl* cmp)(const void*, const void*))
{
    if (!base || nmemb < 2 || size == 0 || !cmp)
        return;
    unsigned char* arr = (unsigned char*)base;
    for (size_t start = nmemb / 2u; start > 0; --start)
    {
        size_t root = start - 1u;
        for (;;)
        {
            size_t child = root * 2u + 1u;
            if (child >= nmemb)
                break;
            if (child + 1u < nmemb && cmp(arr + child * size, arr + (child + 1u) * size) < 0)
                ++child;
            if (cmp(arr + root * size, arr + child * size) < 0)
            {
                m32_swap(arr + root * size, arr + child * size, size);
                root = child;
            }
            else
                break;
        }
    }
    for (size_t end = nmemb - 1u; end > 0; --end)
    {
        m32_swap(arr, arr + end * size, size);
        size_t root = 0;
        for (;;)
        {
            size_t child = root * 2u + 1u;
            if (child >= end)
                break;
            if (child + 1u < end && cmp(arr + child * size, arr + (child + 1u) * size) < 0)
                ++child;
            if (cmp(arr + root * size, arr + child * size) < 0)
            {
                m32_swap(arr + root * size, arr + child * size, size);
                root = child;
            }
            else
                break;
        }
    }
}

__declspec(dllexport) void* bsearch(const void* key, const void* base, size_t nmemb, size_t size,
                                    int(__cdecl* cmp)(const void*, const void*))
{
    const unsigned char* arr = (const unsigned char*)base;
    size_t lo = 0, hi = nmemb;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2u;
        int r = cmp(key, arr + mid * size);
        if (r == 0)
            return (void*)(arr + mid * size);
        if (r < 0)
            hi = mid;
        else
            lo = mid + 1u;
    }
    return (void*)0;
}

__declspec(dllexport) int isspace(int c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}
__declspec(dllexport) int isdigit(int c)
{
    return c >= '0' && c <= '9';
}
__declspec(dllexport) int isupper(int c)
{
    return c >= 'A' && c <= 'Z';
}
__declspec(dllexport) int islower(int c)
{
    return c >= 'a' && c <= 'z';
}
__declspec(dllexport) int isalpha(int c)
{
    return isupper(c) || islower(c);
}
__declspec(dllexport) int isalnum(int c)
{
    return isalpha(c) || isdigit(c);
}
__declspec(dllexport) int tolower(int c)
{
    return isupper(c) ? (c - 'A' + 'a') : c;
}
__declspec(dllexport) int toupper(int c)
{
    return islower(c) ? (c - 'a' + 'A') : c;
}

__declspec(dllexport) int _stricoll(const char* a, const char* b)
{
    return _stricmp(a, b);
}
__declspec(dllexport) int _wcsicoll(const wchar_t16* a, const wchar_t16* b)
{
    return _wcsicmp(a, b);
}

__declspec(dllexport) void* memchr(const void* ptr, int val, size_t n)
{
    const unsigned char* p = (const unsigned char*)ptr;
    unsigned char v = (unsigned char)val;
    for (size_t i = 0; i < n; ++i)
        if (p[i] == v)
            return (void*)(p + i);
    return (void*)0;
}

__declspec(dllexport) char* strncat(char* dst, const char* src, size_t n)
{
    char* p = dst;
    while (*p)
        ++p;
    size_t i = 0;
    for (; i < n && src[i]; ++i)
        p[i] = src[i];
    p[i] = '\0';
    return dst;
}

__declspec(dllexport) size_t strspn(const char* s, const char* acc)
{
    size_t n = 0;
    while (s[n] && strchr(acc, (unsigned char)s[n]))
        ++n;
    return n;
}

__declspec(dllexport) size_t strcspn(const char* s, const char* rej)
{
    size_t n = 0;
    while (s[n] && !strchr(rej, (unsigned char)s[n]))
        ++n;
    return n;
}

__declspec(dllexport) char* strpbrk(const char* s, const char* acc)
{
    while (*s)
    {
        if (strchr(acc, (unsigned char)*s))
            return (char*)s;
        ++s;
    }
    return (char*)0;
}

static char* g_m32_tok = (char*)0;
__declspec(dllexport) char* strtok(char* s, const char* delim)
{
    char* p = s ? s : g_m32_tok;
    if (!p)
        return (char*)0;
    p += strspn(p, delim);
    if (!*p)
    {
        g_m32_tok = (char*)0;
        return (char*)0;
    }
    char* tok = p;
    p += strcspn(p, delim);
    if (*p)
        *p++ = '\0';
    g_m32_tok = p;
    return tok;
}

__declspec(dllexport) char* _strdup(const char* s)
{
    if (!s)
        return (char*)0;
    size_t n = strlen(s) + 1u;
    char* p = (char*)malloc(n);
    if (p)
        memcpy(p, s, n);
    return p;
}

__declspec(dllexport) wchar_t16* wcscpy(wchar_t16* d, const wchar_t16* s)
{
    wchar_t16* p = d;
    while ((*p++ = *s++) != 0)
        ;
    return d;
}

__declspec(dllexport) wchar_t16* wcsncpy(wchar_t16* d, const wchar_t16* s, size_t n)
{
    size_t i = 0;
    for (; i < n && s[i]; ++i)
        d[i] = s[i];
    for (; i < n; ++i)
        d[i] = 0;
    return d;
}

__declspec(dllexport) wchar_t16* wcscat(wchar_t16* d, const wchar_t16* s)
{
    wchar_t16* p = d;
    while (*p)
        ++p;
    while ((*p++ = *s++) != 0)
        ;
    return d;
}

__declspec(dllexport) int wcscmp(const wchar_t16* a, const wchar_t16* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (int)*a - (int)*b;
}

__declspec(dllexport) int wcsncmp(const wchar_t16* a, const wchar_t16* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        if (a[i] != b[i] || a[i] == 0)
            return (int)a[i] - (int)b[i];
    }
    return 0;
}

__declspec(dllexport) unsigned long strtoul(const char* s, char** endp, int base)
{
    const char* p = s;
    while (isspace((unsigned char)*p))
        ++p;
    int neg = 0;
    if (*p == '-')
    {
        neg = 1;
        ++p;
    }
    else if (*p == '+')
        ++p;
    if (base == 0)
    {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        {
            base = 16;
            p += 2;
        }
        else if (p[0] == '0')
            base = 8;
        else
            base = 10;
    }
    else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        p += 2;
    unsigned long acc = 0;
    while (*p)
    {
        int d = -1;
        if (*p >= '0' && *p <= '9')
            d = *p - '0';
        else if (*p >= 'a' && *p <= 'z')
            d = 10 + (*p - 'a');
        else if (*p >= 'A' && *p <= 'Z')
            d = 10 + (*p - 'A');
        if (d < 0 || d >= base)
            break;
        acc = acc * (unsigned long)base + (unsigned long)d;
        ++p;
    }
    if (endp)
        *endp = (char*)p;
    return neg ? (0UL - acc) : acc;
}

__declspec(dllexport) long strtol(const char* s, char** endp, int base)
{
    return (long)strtoul(s, endp, base);
}

/* Correctly rounded conversion lives in common/duet_strtod.h. */
__declspec(dllexport) double strtod(const char* s, char** endp)
{
    int range = 0;
    const double r = duet_strtod(s, endp, &range);
    if (range)
        *_errno() = 34; /* ERANGE */
    return r;
}

/* ------------------------------------------------------------------
 * Time & signal
 * ------------------------------------------------------------------ */

static int g_m32_tm[9] = {0, 0, 0, 1, 0, 125, 3, 0, 0};

__declspec(dllexport) time_t32 time(time_t32* t)
{
    time_t32 now = 1735689600L + (time_t32)((unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */) / 100u);
    if (t)
        *t = now;
    return now;
}

/* STUB: localtime returns one fixed date whatever the time_t. */
__declspec(dllexport) void* localtime(const time_t32* t)
{
    (void)t;
    return (void*)g_m32_tm;
}

__declspec(dllexport) void* gmtime(const time_t32* t)
{
    (void)t;
    return (void*)g_m32_tm;
}

/* STUB: mktime does not convert the struct tm. */
__declspec(dllexport) time_t32 mktime(void* tm)
{
    (void)tm;
    return 1735689600L;
}

__declspec(dllexport) size_t strftime(char* s, size_t maxn, const char* fmt, const void* tm)
{
    if (!tm)
        return 0;
    const int* t = (const int*)tm; /* struct tm: nine ints */
    return (size_t)duet_strftime_format(s, maxn, fmt, t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7]);
}

typedef void(__cdecl* sig_handler_t)(int);
static sig_handler_t g_m32_sigs[32];

__declspec(dllexport) sig_handler_t signal(int sig, sig_handler_t fn)
{
    if (sig < 0 || sig >= 32)
        return (sig_handler_t)0;
    sig_handler_t prev = g_m32_sigs[sig];
    g_m32_sigs[sig] = fn;
    return prev;
}

/* ------------------------------------------------------------------
 * Formatted stdio (printf / fprintf / sprintf / vsnprintf / putchar)
 * ------------------------------------------------------------------ */

/* Divide in 16-bit steps (base <= 16): this DLL links no __udivdi3. */
static unsigned m32_divmod(unsigned long long* value, unsigned base)
{
    const unsigned hi = (unsigned)(*value >> 32);
    const unsigned lo = (unsigned)*value;
    const unsigned q_hi = hi / base;
    unsigned step = ((hi % base) << 16) | (lo >> 16);
    const unsigned q_mid = step / base;
    step = ((step % base) << 16) | (lo & 0xFFFFu);
    *value = ((unsigned long long)q_hi << 32) | (q_mid << 16) | (step / base);
    return step % base;
}

/* A width or precision; a number too large to matter stops growing. */
static int m32_fmt_number(const char** p)
{
    int v = 0;
    for (; **p >= '0' && **p <= '9'; ++*p)
        if (v < 100000000)
            v = v * 10 + (**p - '0');
    return v;
}

static int m32_vfmt(char* out, size_t cap, const char* fmt, va_list ap)
{
    size_t pos = 0;
#define EMIT32(ch)                                                                                                     \
    do                                                                                                                 \
    {                                                                                                                  \
        if (out && pos + 1 < cap)                                                                                      \
            out[pos] = (char)(ch);                                                                                     \
        ++pos;                                                                                                         \
    } while (0)
    for (const char* p = fmt; *p; ++p)
    {
        if (*p != '%')
        {
            EMIT32(*p);
            continue;
        }
        ++p;
        if (*p == '%')
        {
            EMIT32('%');
            continue;
        }
        int left = 0, zero = 0, width = 0, force_sign = 0, space_sign = 0, alt_form = 0;
        while (*p == '-' || *p == '0' || *p == '+' || *p == ' ' || *p == '#')
        {
            if (*p == '-')
                left = 1;
            else if (*p == '0')
                zero = 1;
            else if (*p == '+')
                force_sign = 1;
            else if (*p == ' ')
                space_sign = 1;
            else if (*p == '#')
                alt_form = 1;
            ++p;
        }
        if (*p == '*')
        {
            width = va_arg(ap, int);
            if (width < 0)
            {
                left = 1;
                width = (int)(0u - (unsigned)width);
            }
            ++p;
        }
        else
            width = m32_fmt_number(&p);
        int prec = -1; /* negative, also from '*': none given */
        if (*p == '.')
        {
            ++p;
            if (*p == '*')
            {
                prec = va_arg(ap, int);
                if (prec > 100000000)
                    prec = 100000000; /* more digits than any field holds; the padding below stays in range */
                ++p;
            }
            else
                prec = m32_fmt_number(&p);
        }
        /* Only ll, I64 and j name a 64-bit argument on i386. */
        int is_64 = 0, is_l = 0, is_h = 0;
        for (;;)
        {
            if ((p[0] == 'l' && p[1] == 'l') || (p[0] == 'I' && p[1] == '6' && p[2] == '4'))
            {
                is_64 = 1;
                p += p[0] == 'l' ? 2 : 3;
            }
            else if (p[0] == 'I' && p[1] == '3' && p[2] == '2')
                p += 3;
            else if (*p == 'j')
            {
                is_64 = 1;
                ++p;
            }
            else if (*p == 'l' || *p == 'w' || *p == 'h')
            {
                is_l |= *p != 'h';
                is_h |= *p == 'h';
                ++p;
            }
            else if (*p == 'z' || *p == 't' || *p == 'I' || *p == 'L')
                ++p;
            else
                break;
        }
        char sp = *p;
        if (!sp)
            break;
        if (sp == 's' || sp == 'S')
        {
            /* %ls, %ws and %S are UTF-16. The precision bounds the reads too:
             * the field need not be NUL-terminated. */
            const void* arg = va_arg(ap, const void*);
            const int wide = arg && !is_h && (is_l || sp == 'S');
            const wchar_t16* ws = (const wchar_t16*)arg;
            const char* s = arg ? (const char*)arg : "(null)";
            size_t len = 0;
            while ((prec < 0 || len < (size_t)prec) && (wide ? ws[len] != 0 : s[len] != 0))
                ++len;
            if (!left)
                for (int k = (int)len; k < width; ++k)
                    EMIT32(' ');
            for (size_t k = 0; k < len; ++k)
                EMIT32(!wide ? s[k] : ws[k] <= 0x7Fu ? (char)ws[k] : '?');
            if (left)
                for (int k = (int)len; k < width; ++k)
                    EMIT32(' ');
        }
        else if (sp == 'c')
        {
            EMIT32(va_arg(ap, int) & 0xFF);
        }
        else if (sp == 'd' || sp == 'i' || sp == 'u' || sp == 'x' || sp == 'X' || sp == 'p')
        {
            unsigned base = (sp == 'x' || sp == 'X' || sp == 'p') ? 16u : 10u;
            const char* digs = (sp == 'X') ? "0123456789ABCDEF" : "0123456789abcdef";
            unsigned long long uv = 0;
            int neg = 0;
            if (sp == 'p')
                uv = (ULONG)(unsigned long)va_arg(ap, void*);
            else if (sp == 'd' || sp == 'i')
            {
                const long long sv = is_64 ? va_arg(ap, long long) : (long long)va_arg(ap, int);
                neg = sv < 0;
                uv = neg ? 0ull - (unsigned long long)sv : (unsigned long long)sv;
            }
            else
                uv = is_64 ? va_arg(ap, unsigned long long) : (unsigned long long)va_arg(ap, unsigned);
            char tmp[32];
            int n = 0;
            if (uv == 0 && prec != 0)
                tmp[n++] = '0';
            else
                while (uv != 0)
                    tmp[n++] = digs[m32_divmod(&uv, base)];
            const int zeros = prec > n ? prec - n : 0; /* least number of digits */
            int total = n + zeros + (neg ? 1 : 0);
            char pad = (zero && !left && prec < 0) ? '0' : ' ';
            if (neg && pad == '0')
                EMIT32('-');
            if (!left)
                for (int k = total; k < width; ++k)
                    EMIT32(pad);
            if (neg && pad != '0')
                EMIT32('-');
            for (int k = 0; k < zeros; ++k)
                EMIT32('0');
            for (int k = n - 1; k >= 0; --k)
                EMIT32(tmp[k]);
            if (left)
                for (int k = total; k < width; ++k)
                    EMIT32(' ');
        }
        else if (sp == 'f' || sp == 'F' || sp == 'e' || sp == 'E' || sp == 'g' || sp == 'G')
        {
            const double d = va_arg(ap, double);
            char fbuf[64];
            const unsigned int n =
                msvcrt32_format_double(d, sp, prec, alt_form, force_sign, space_sign, fbuf, (unsigned int)sizeof(fbuf));
            const char pad = (zero && !left) ? '0' : ' ';
            unsigned int start_i = 0u;
            if (pad == '0' && n > 0u && (fbuf[0] == '-' || fbuf[0] == '+' || fbuf[0] == ' '))
            {
                EMIT32(fbuf[0]);
                start_i = 1u;
            }
            if (!left)
                for (int k = (int)n; k < width; ++k)
                    EMIT32(pad);
            for (unsigned int k = start_i; k < n; ++k)
                EMIT32(fbuf[k]);
            if (left)
                for (int k = (int)n; k < width; ++k)
                    EMIT32(' ');
        }
    }
    if (out && cap > 0)
        out[pos < cap ? pos : cap - 1u] = '\0';
#undef EMIT32
    return (int)pos;
}

__declspec(dllexport) int _vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap)
{
    return m32_vfmt(buf, cap, fmt, ap);
}

__declspec(dllexport) int vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap)
{
    return m32_vfmt(buf, cap, fmt, ap);
}

__declspec(dllexport) int sprintf(char* buf, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = m32_vfmt(buf, 4096u, fmt, ap);
    va_end(ap);
    return n;
}

__declspec(dllexport) int vfprintf(void* stream, const char* fmt, va_list ap)
{
    char tmp[1024];
    int n = m32_vfmt(tmp, sizeof(tmp), fmt, ap);
    if (n > 0)
    {
        size_t w = (size_t)n < sizeof(tmp) - 1u ? (size_t)n : sizeof(tmp) - 1u;
        fwrite(tmp, 1u, w, stream);
    }
    return n;
}

__declspec(dllexport) int fprintf(void* stream, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vfprintf(stream, fmt, ap);
    va_end(ap);
    return n;
}

__declspec(dllexport) int printf(const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    unsigned char* iob = (unsigned char*)__iob_func();
    int n = vfprintf((void*)(iob + 32), fmt, ap);
    va_end(ap);
    return n;
}

__declspec(dllexport) int putchar(int c)
{
    unsigned char* iob = (unsigned char*)__iob_func();
    return fputc(c, (void*)(iob + 32));
}

__declspec(dllexport) int getchar(void)
{
    return fgetc(__iob_func());
}

__declspec(dllexport) int getc(void* stream)
{
    return fgetc(stream);
}

/* ------------------------------------------------------------------
 * Locale / env / error / process / POSIX helpers (zipalign, sort)
 * ------------------------------------------------------------------ */

struct m32_lconv
{
    char* decimal_point;
    char* thousands_sep;
    char* grouping;
    char* int_curr_symbol;
    char* currency_symbol;
    char* mon_decimal_point;
    char* mon_thousands_sep;
    char* mon_grouping;
    char* positive_sign;
    char* negative_sign;
    char int_frac_digits;
    char frac_digits;
    char p_cs_precedes;
    char p_sep_by_space;
    char n_cs_precedes;
    char n_sep_by_space;
    char p_sign_posn;
    char n_sign_posn;
};

static char g_m32_dot[] = ".";
static char g_m32_empty[] = "";

static struct m32_lconv g_m32_lconv = {
    g_m32_dot,   g_m32_empty, g_m32_empty, g_m32_empty, g_m32_empty, g_m32_empty, g_m32_empty, g_m32_empty, g_m32_empty,
    g_m32_empty, 127,         127,         127,         127,         127,         127,         127,         127,
};

__declspec(dllexport) int __lconv_init(void)
{
    return 0;
}

__declspec(dllexport) struct m32_lconv* localeconv(void)
{
    return &g_m32_lconv;
}

/* Locale model: the only locale with data in this CRT is "C" (ASCII
 * ctype, "." decimal point, no grouping). setlocale accepts "C", "POSIX"
 * and "" (the user-default locale, which is "C" here) for LC_ALL (0) and
 * each category LC_COLLATE..LC_TIME (1..5); any other name, or a
 * category outside 0..5, fails with NULL instead of pretending to
 * switch. A NULL locale queries the current name, which is always "C". */
static int m32_locale_is_c(const char* s)
{
    if (s[0] == 0)
        return 1;
    if (s[0] == 'C' && s[1] == 0)
        return 1;
    return s[0] == 'P' && s[1] == 'O' && s[2] == 'S' && s[3] == 'I' && s[4] == 'X' && s[5] == 0;
}

__declspec(dllexport) char* setlocale(int category, const char* locale)
{
    static char c_locale[] = "C";
    if (category < 0 || category > 5)
        return (char*)0;
    if (!locale)
        return c_locale;
    return m32_locale_is_c(locale) ? c_locale : (char*)0;
}

__declspec(dllexport) char* getenv(const char* name)
{
    (void)name;
    return (char*)0;
}

__declspec(dllexport) char* strerror(int errnum)
{
    static char kOk[] = "No error";
    static char kNoEnt[] = "No such file or directory";
    static char kAcces[] = "Permission denied";
    static char kInval[] = "Invalid argument";
    static char kOther[] = "Unknown error";
    if (errnum == 0)
        return kOk;
    if (errnum == 2)
        return kNoEnt;
    if (errnum == 13)
        return kAcces;
    if (errnum == 22)
        return kInval;
    return kOther;
}

__declspec(dllexport) long _get_osfhandle(int fd)
{
    if (fd == 0)
        return (long)0xFFFFFFF6u;
    if (fd == 1)
        return (long)0xFFFFFFF5u;
    if (fd == 2)
        return (long)0xFFFFFFF4u;
    if (fd >= 3 && fd < 32 && g_m32_fds[fd] != 0u)
        return (long)g_m32_fds[fd];
    return -1L;
}

__declspec(dllexport) int _getpid(void)
{
    return duet_syscall0(8 /* SYS_GETPROCID */);
}

__declspec(dllexport) int _access(const char* path, int mode)
{
    unsigned char info[56];
    if (!path || !path[0] || m32_query_path(path, info) != 0)
        return -1;
    unsigned attrs = 0;
    memcpy(&attrs, info + 48, sizeof(attrs));
    /* Mode bit 2 asks for write permission, which a read-only file lacks. */
    return ((mode & 2) != 0 && (attrs & 0x11u) == 0x01u) ? -1 : 0;
}

__declspec(dllexport) int strcpy_s(char* dst, size_t dstsz, const char* src)
{
    if (!dst || dstsz == 0)
        return 22; /* EINVAL */
    if (!src)
    {
        dst[0] = '\0';
        return 22;
    }
    size_t i = 0;
    while (src[i] != '\0')
    {
        if (i + 1u >= dstsz)
        {
            dst[0] = '\0';
            return 34; /* ERANGE */
        }
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
    return 0;
}

extern int strcmp(const char*, const char*);
extern int strncmp(const char*, const char*, size_t);
extern int _strnicmp(const char*, const char*, size_t);
extern int _wcsnicmp(const wchar_t16*, const wchar_t16*, size_t);

__declspec(dllexport) int strcoll(const char* a, const char* b)
{
    return strcmp(a, b);
}

__declspec(dllexport) int _strncoll(const char* a, const char* b, size_t n)
{
    return strncmp(a, b, n);
}

__declspec(dllexport) int _strnicoll(const char* a, const char* b, size_t n)
{
    return _strnicmp(a, b, n);
}

__declspec(dllexport) int wcscoll(const wchar_t16* a, const wchar_t16* b)
{
    return wcscmp(a, b);
}

__declspec(dllexport) int _wcsncoll(const wchar_t16* a, const wchar_t16* b, size_t n)
{
    return wcsncmp(a, b, n);
}

__declspec(dllexport) int _wcsnicoll(const wchar_t16* a, const wchar_t16* b, size_t n)
{
    return _wcsnicmp(a, b, n);
}
