/* Companion TU isolating userland/libs/ucrtbase_32/ucrtbase_32.c for gm:s63:02. */
#define DUETOS_UCRTBASE32_HOST_TEST 1
#define DUETOS_COMMON_DUET32_SYSCALL_H /* the calls below stand in for it */

extern int dp_u32_syscall(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                          unsigned long long a4);

static int duet_syscall0(unsigned nr)
{
    return dp_u32_syscall(nr, 0, 0, 0, 0);
}
static int duet_syscall1(unsigned nr, unsigned long long a1)
{
    return dp_u32_syscall(nr, a1, 0, 0, 0);
}
static int duet_syscall2(unsigned nr, unsigned long long a1, unsigned long long a2)
{
    return dp_u32_syscall(nr, a1, a2, 0, 0);
}
static int duet_syscall3(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3)
{
    return dp_u32_syscall(nr, a1, a2, a3, 0);
}
static int duet_syscall4(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4)
{
    return dp_u32_syscall(nr, a1, a2, a3, a4);
}
static int duet_syscall5(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5)
{
    (void)a5;
    return dp_u32_syscall(nr, a1, a2, a3, a4);
}
static int duet_syscall6(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5, unsigned long long a6)
{
    (void)a5;
    (void)a6;
    return dp_u32_syscall(nr, a1, a2, a3, a4);
}

#define __declspec(x) static
#define __stdcall
#define __cdecl
#include "../../userland/libs/ucrtbase_32/ucrtbase_32.c"
#undef __cdecl
#undef __stdcall
#undef __declspec

int dp_u32_install_fd(int fd, unsigned int handle)
{
    if (fd < 3 || fd >= 32)
        return -1;
    g_fd_handles[fd] = handle;
    return fd;
}

void* dp_u32_install_file(int idx, int fd)
{
    if (idx < 3 || idx >= 32)
        return (void*)0;
    g_files[idx].fd = fd;
    g_files[idx].eof = 0;
    g_files[idx].err = 0;
    g_files[idx].unget = -1;
    g_files[idx].used = 1;
    return &g_files[idx];
}

long long dp_u32_lseeki64(int fd, long long off, int origin)
{
    return _lseeki64(fd, off, origin);
}

int dp_u32_fseeki64(void* f, long long off, int whence)
{
    return _fseeki64(f, off, whence);
}

long long dp_u32_ftelli64(void* f)
{
    return _ftelli64(f);
}

int dp_u32_chsize_s(int fd, long long size)
{
    return _chsize_s(fd, size);
}

int dp_u32_open(const char* path, int oflag)
{
    return _open(path, oflag);
}

int dp_u32_close(int fd)
{
    return _close(fd);
}

int dp_u32_read(int fd, void* buf, unsigned cnt)
{
    return _read(fd, buf, cnt);
}

int dp_u32_write(int fd, const void* buf, unsigned cnt)
{
    return _write(fd, buf, cnt);
}

long long dp_u32_lseek(int fd, long long off, int origin)
{
    return _lseek(fd, (long)off, origin);
}

int dp_u32_remove(const char* path)
{
    return remove(path);
}

int dp_u32_rename(const char* from, const char* to)
{
    return rename(from, to);
}

int dp_u32_stat64(const char* path, void* st)
{
    return _stat64(path, st);
}

int dp_u32_stat64i32(const char* path, void* st)
{
    return _stat64i32(path, st);
}

int dp_u32_fstat64(int fd, void* st)
{
    return _fstat64(fd, st);
}

int dp_u32_fstat64i32(int fd, void* st)
{
    return _fstat64i32(fd, st);
}

void* dp_u32_fopen(const char* path, const char* mode)
{
    return fopen(path, mode);
}

int dp_u32_fclose(void* f)
{
    return fclose(f);
}

unsigned dp_u32_fwrite(const void* p, unsigned n, void* f)
{
    return (unsigned)fwrite(p, 1, n, f);
}

unsigned dp_u32_fread(void* p, unsigned n, void* f)
{
    return (unsigned)fread(p, 1, n, f);
}

int dp_u32_errno(void)
{
    return *_errno();
}

int dp_u32_snprintf_s(char* buf, unsigned cap, unsigned maxc, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = __stdio_common_vsnprintf_s(0, buf, cap, maxc, fmt, (void*)0, ap);
    va_end(ap);
    return n;
}

int dp_u32_sprintf_s(char* buf, unsigned cap, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = __stdio_common_vsprintf_s(0, buf, cap, fmt, (void*)0, ap);
    va_end(ap);
    return n;
}

int dp_u32_swprintf(unsigned short* buf, unsigned cap, const unsigned short* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = __stdio_common_vswprintf(0, buf, cap, fmt, (void*)0, ap);
    va_end(ap);
    return n;
}

int dp_u32_snwprintf_s(unsigned short* buf, unsigned cap, unsigned maxc, const unsigned short* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = __stdio_common_vsnwprintf_s(0, buf, cap, maxc, fmt, (void*)0, ap);
    va_end(ap);
    return n;
}

void* dp_u32_wfopen(const unsigned short* path, const unsigned short* mode)
{
    return _wfopen(path, mode);
}

int dp_u32_wopen(const unsigned short* path, int oflag)
{
    return _wopen(path, oflag);
}

int dp_u32_wstat64(const unsigned short* path, void* st)
{
    return _wstat64(path, st);
}

int dp_u32_wstat64i32(const unsigned short* path, void* st)
{
    return _wstat64i32(path, st);
}

unsigned long dp_u32_strftime(char* dst, unsigned long cap, const char* fmt, const int* tm)
{
    return (unsigned long)strftime(dst, cap, fmt, tm);
}

int dp_u32_format(char* out, int cap, const char* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = __stdio_common_vsprintf(0, out, (size_t)cap, fmt, (void*)0, ap);
    va_end(ap);
    return n;
}

int dp_u32_wformat(unsigned short* out, int cap, const unsigned short* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = __stdio_common_vswprintf(0, out, (size_t)cap, fmt, (void*)0, ap);
    va_end(ap);
    return n;
}

/* The current directory the DLL reads; a buffer of no use when it reads none. */
char* dp_u32_directory_slot(void)
{
#ifdef DUET_PROCESS_DIRECTORY_SLOT
    return DUET_PROCESS_DIRECTORY_SLOT;
#else
    static char none[128];
    return none;
#endif
}
