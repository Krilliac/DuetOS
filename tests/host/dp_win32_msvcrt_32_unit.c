/* Companion TU isolating userland/libs/msvcrt_32/msvcrt_32_ext.c: its
 * exports become file-static and the int 0x80 trampolines are replaced by
 * the test's fake kernel. */
#define DUETOS_MSVCRT32_HOST_TEST 1
#define DUETOS_COMMON_DUET32_SYSCALL_H

extern int dp_m32_syscall(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                          unsigned long long a4);

static int duet_syscall0(int nr)
{
    return dp_m32_syscall((unsigned)nr, 0, 0, 0, 0);
}
static int duet_syscall1(int nr, unsigned long long a1)
{
    return dp_m32_syscall((unsigned)nr, a1, 0, 0, 0);
}
static int duet_syscall2(int nr, unsigned long long a1, unsigned long long a2)
{
    return dp_m32_syscall((unsigned)nr, a1, a2, 0, 0);
}
static int duet_syscall3(int nr, unsigned long long a1, unsigned long long a2, unsigned long long a3)
{
    return dp_m32_syscall((unsigned)nr, a1, a2, a3, 0);
}
static int duet_syscall4(int nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4)
{
    return dp_m32_syscall((unsigned)nr, a1, a2, a3, a4);
}
static int duet_syscall5(int nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5)
{
    (void)a5;
    return dp_m32_syscall((unsigned)nr, a1, a2, a3, a4);
}

/* Symbols msvcrt_32_ext.c expects from the DLL's other TUs. Renamed so the
 * 32-bit size_t prototypes never bind to the host C library. */
#define malloc m32h_malloc
#define memcpy m32h_memcpy
#define memset m32h_memset
#define strlen m32h_strlen
#define strchr m32h_strchr
#define strcmp m32h_strcmp
#define strncmp m32h_strncmp
#define _stricmp m32h_stricmp
#define _strnicmp m32h_strnicmp
#define _wcsicmp m32h_wcsicmp
#define _wcsnicmp m32h_wcsnicmp
#define fwrite m32h_fwrite
#define fputc m32h_fputc
#define fgetc m32h_fgetc
#define __iob_func m32h_iob_func

#define __declspec(x) static
#define __cdecl
#define __stdcall
#include "../../userland/libs/msvcrt_32/msvcrt_32_ext.c"
#undef __stdcall
#undef __cdecl
#undef __declspec

void* memcpy(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
    return dst;
}
void* memset(void* dst, int v, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    for (size_t i = 0; i < n; ++i)
        d[i] = (unsigned char)v;
    return dst;
}
size_t strlen(const char* s)
{
    size_t n = 0;
    while (s[n])
        ++n;
    return n;
}
void* malloc(size_t sz)
{
    (void)sz;
    return (void*)0;
}
char* strchr(const char* s, int c)
{
    for (; *s; ++s)
        if (*s == (char)c)
            return (char*)s;
    return (char*)0;
}
int strcmp(const char* a, const char* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (unsigned char)*a - (unsigned char)*b;
}
int strncmp(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (a[i] != b[i] || !a[i])
            return (unsigned char)a[i] - (unsigned char)b[i];
    return 0;
}
int _stricmp(const char* a, const char* b)
{
    return strcmp(a, b);
}
int _strnicmp(const char* a, const char* b, size_t n)
{
    return strncmp(a, b, n);
}
int _wcsicmp(const wchar_t16* a, const wchar_t16* b)
{
    (void)a;
    (void)b;
    return 0;
}
int _wcsnicmp(const wchar_t16* a, const wchar_t16* b, size_t n)
{
    (void)a;
    (void)b;
    (void)n;
    return 0;
}
size_t fwrite(const void* buf, size_t sz, size_t n, void* fp)
{
    (void)buf;
    (void)sz;
    (void)fp;
    return n;
}
int fputc(int c, void* fp)
{
    (void)fp;
    return c;
}
int fgetc(void* fp)
{
    (void)fp;
    return -1;
}
void* __iob_func(void)
{
    static unsigned char iob[96];
    return iob;
}

static int g_m32h_errno = 0;
int* _errno(void)
{
    return &g_m32h_errno;
}
int dp_m32_errno(void)
{
    return g_m32h_errno;
}

int dp_m32_open(const char* path, int oflag)
{
    return _open(path, oflag);
}
int dp_m32_close(int fd)
{
    return _close(fd);
}
int dp_m32_read(int fd, void* buf, unsigned cnt)
{
    return _read(fd, buf, cnt);
}
int dp_m32_write(int fd, const void* buf, unsigned cnt)
{
    return _write(fd, buf, cnt);
}
long long dp_m32_lseek(int fd, long long off, int origin)
{
    return _lseek(fd, (long)off, origin);
}
long long dp_m32_lseeki64(int fd, long long off, int origin)
{
    return _lseeki64(fd, off, origin);
}
int dp_m32_stat(const char* path, void* st)
{
    return _stat(path, st);
}
int dp_m32_fstati64(int fd, void* st)
{
    return _fstati64(fd, st);
}
int dp_m32_access(const char* path, int mode)
{
    return _access(path, mode);
}
int dp_m32_sprintf(char* buf, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(buf, 128u, fmt, ap);
    va_end(ap);
    return n;
}

int dp_m32_format(char* out, int cap, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = _vsnprintf(out, (size_t)cap, fmt, ap);
    va_end(ap);
    return n;
}

/* The shipping sprintf, which has no idea of the buffer's size. */
int (*dp_m32_sprintf_export)(char*, const char*, ...) = sprintf;

/* The current directory the DLL reads; a buffer of no use when it reads none. */
char* dp_m32_directory_slot(void)
{
#ifdef DUET_PROCESS_DIRECTORY_SLOT
    return DUET_PROCESS_DIRECTORY_SLOT;
#else
    static char none[128];
    return none;
#endif
}
