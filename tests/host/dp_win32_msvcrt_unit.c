/* Companion TU isolating userland/libs/msvcrt/msvcrt.c so freestanding CRT
 * exports never collide with host glibc / ASan symbols. */
#define DUETOS_MSVCRT_HOST_TEST 1

extern long long dp_msvcrt_mock_open(const char* p, long long len);
extern long long dp_msvcrt_mock_close(long long h);
extern long long dp_msvcrt_mock_seek(long long h, long long off, long long whence);
extern long long dp_msvcrt_mock_unlink(const char* p, long long len);
extern long long dp_msvcrt_mock_create(const char* p, long long len);
extern long long dp_msvcrt_mock_truncate(long long h, long long sz);
extern long long dp_msvcrt_mock_heap_alloc(long long sz);
extern void dp_msvcrt_mock_heap_free(void* p);

static long long msvcrt_sys_open_raw(const char* p, long long len)
{
    return dp_msvcrt_mock_open(p, len);
}
static long long msvcrt_sys_close_raw(long long h)
{
    return dp_msvcrt_mock_close(h);
}
static long long msvcrt_sys_seek_raw(long long h, long long off, long long whence)
{
    return dp_msvcrt_mock_seek(h, off, whence);
}
static long long msvcrt_sys_unlink_raw(const char* p, long long len)
{
    return dp_msvcrt_mock_unlink(p, len);
}
static long long msvcrt_sys_create_raw(const char* p, long long len)
{
    return dp_msvcrt_mock_create(p, len);
}
static long long msvcrt_sys_truncate_raw(long long h, long long sz)
{
    return dp_msvcrt_mock_truncate(h, sz);
}
static long long msvcrt_sys_heap_alloc_raw(long long sz)
{
    return dp_msvcrt_mock_heap_alloc(sz);
}
static void msvcrt_sys_heap_free_raw(void* p)
{
    dp_msvcrt_mock_heap_free(p);
}

#define __declspec(x) static
#include "../../userland/libs/msvcrt/msvcrt.c"
#undef __declspec

void* dp_msvcrt_fopen(const char* path, const char* mode)
{
    return (void*)fopen(path, mode);
}

int dp_msvcrt_fclose(void* f)
{
    return fclose((DUETOS_FILE*)f);
}

int dp_msvcrt_remove(const char* path)
{
    return remove(path);
}

int dp_msvcrt_open(const char* path, int oflag)
{
    return _open(path, oflag);
}

int dp_msvcrt_wopen(const unsigned short* path, int oflag)
{
    return _wopen(path, oflag);
}

void* dp_msvcrt_wfopen(const unsigned short* path, const unsigned short* mode)
{
    return (void*)_wfopen(path, mode);
}

int dp_msvcrt_errno(void)
{
    return *_errno();
}

int dp_msvcrt_write(int fd, const void* buf, unsigned cnt)
{
    return _write(fd, buf, cnt);
}

int dp_msvcrt_puts(const char* s)
{
    return puts(s);
}

int dp_msvcrt_cputs(const char* s)
{
    return _cputs(s);
}

unsigned long long dp_msvcrt_fwrite_stdout(const void* p, unsigned long long n)
{
    return fwrite(p, 1, n, &_iob[1]);
}

int dp_msvcrt_format(char* out, int cap, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = msvcrt_vfmt(out, (size_t)cap, fmt, ap);
    va_end(ap);
    return n;
}

int dp_msvcrt_wformat(unsigned short* out, int cap, const unsigned short* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = vswprintf_s(out, (size_t)cap, fmt, ap);
    va_end(ap);
    return n;
}

/* g-win-answers: sec, min, hour, mday, mon, year, wday, yday of a UTC time. */
void dp_msvcrt_localtime(long long t, int out[8])
{
    const int* tm = (const int*)(const void*)_localtime64(&t);
    for (int i = 0; i < 8; ++i)
        out[i] = tm[i];
}

long long dp_msvcrt_mktime(int sec, int min, int hour, int mday, int mon, int year)
{
    struct msvcrt_tm tm = {sec, min, hour, mday, mon, year, 0, 0, 0};
    return _mktime64(&tm);
}

/* The current directory the DLL reads; a buffer of no use when it reads none. */
char* dp_msvcrt_directory_slot(void)
{
#ifdef DUET_PROCESS_DIRECTORY_SLOT
    return DUET_PROCESS_DIRECTORY_SLOT;
#else
    static char none[128];
    return none;
#endif
}
