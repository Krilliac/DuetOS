/* Companion TU isolating userland/libs/ucrtbase/ucrtbase.c for host testing. */
#define DUETOS_UCRTBASE_HOST_TEST 1

extern long long dp_ucrt_mock_heap_alloc(long long sz);
extern void dp_ucrt_mock_heap_free(void* p);
extern long long dp_ucrt_mock_open(const char* p, long long len);
extern long long dp_ucrt_mock_close(long long h);
extern long long dp_ucrt_mock_seek(long long h, long long off, long long whence);
extern long long dp_ucrt_mock_unlink(const char* p, long long len);
extern long long dp_ucrt_mock_create(const char* p, long long len);
extern long long dp_ucrt_mock_truncate(long long h, long long sz);
extern long long dp_ucrt_mock_query_attrs(const char* p, long long len, void* info, long long cap);

static long long ucrt_sys_heap_alloc_raw(long long sz)
{
    return dp_ucrt_mock_heap_alloc(sz);
}
static void ucrt_sys_heap_free_raw(void* p)
{
    dp_ucrt_mock_heap_free(p);
}
static long long ucrt_sys_open_raw(const char* p, long long len)
{
    return dp_ucrt_mock_open(p, len);
}
static long long ucrt_sys_close_raw(long long h)
{
    return dp_ucrt_mock_close(h);
}
static long long ucrt_sys_seek_raw(long long h, long long off, long long whence)
{
    return dp_ucrt_mock_seek(h, off, whence);
}
static long long ucrt_sys_unlink_raw(const char* p, long long len)
{
    return dp_ucrt_mock_unlink(p, len);
}
static long long ucrt_sys_create_raw(const char* p, long long len)
{
    return dp_ucrt_mock_create(p, len);
}
static long long ucrt_sys_truncate_raw(long long h, long long sz)
{
    return dp_ucrt_mock_truncate(h, sz);
}
void dp_ucrt_mock_process_exit(unsigned int code) __attribute__((noreturn));
__attribute__((unused, noreturn)) static void ucrt_sys_process_exit(unsigned int code)
{
    dp_ucrt_mock_process_exit(code);
}

#define __declspec(x) static
#include "../../userland/libs/ucrtbase/ucrtbase.c"
#undef __declspec

/* which: 0 exit, 1 _exit, 2 abort, 3 terminate, 4 _invalid_parameter_noinfo_noreturn */
void dp_ucrt_call_exit(int which, int code)
{
    if (which == 0)
        exit(code);
    if (which == 1)
        _exit(code);
    if (which == 2)
        abort();
    if (which == 3)
        terminate();
    _invalid_parameter_noinfo_noreturn();
}

int dp_ucrt_write(int fd, const void* buf, unsigned cnt)
{
    return _write(fd, buf, cnt);
}

void* dp_ucrt_fopen(const char* path, const char* mode)
{
    return (void*)fopen(path, mode);
}

int dp_ucrt_fclose(void* f)
{
    return fclose((FILE*)f);
}

int dp_ucrt_remove(const char* path)
{
    return remove(path);
}

int dp_ucrt_open(const char* path, int oflag)
{
    return _open(path, oflag);
}

int dp_ucrt_errno(void)
{
    return g_errno;
}

void* dp_ucrt_wfopen(const unsigned short* path, const unsigned short* mode)
{
    return (void*)_wfopen(path, mode);
}

int dp_ucrt_wopen(const unsigned short* path, int oflag)
{
    return _wopen(path, oflag);
}

int dp_ucrt_wstat64(const unsigned short* path, void* st)
{
    return _wstat64(path, (struct ucrt_stat64*)st);
}

int dp_ucrt_wstat64i32(const unsigned short* path, void* st)
{
    return _wstat64i32(path, (struct ucrt_stat64i32*)st);
}

int dp_ucrt_puts(const char* s)
{
    return puts(s);
}

unsigned long long dp_ucrt_fwrite_stdout(const void* p, unsigned long long n)
{
    return fwrite(p, 1, n, (FILE*)__acrt_iob_func(1));
}

int dp_ucrt_format(char* out, int cap, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = vfmt(out, (size_t)cap, fmt, ap);
    va_end(ap);
    return n;
}

int dp_ucrt_wformat(unsigned short* out, int cap, const unsigned short* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = vswprintf_s(out, (size_t)cap, fmt, ap);
    va_end(ap);
    return n;
}

/* The current directory the DLL reads; a buffer of no use when it reads none. */
char* dp_ucrt_directory_slot(void)
{
#ifdef DUET_PROCESS_DIRECTORY_SLOT
    return DUET_PROCESS_DIRECTORY_SLOT;
#else
    static char none[128];
    return none;
#endif
}
