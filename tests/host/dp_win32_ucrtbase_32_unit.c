/* Companion TU isolating userland/libs/ucrtbase_32/ucrtbase_32.c for gm:s63:02. */
#define DUETOS_UCRTBASE32_HOST_TEST 1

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

unsigned long dp_u32_strftime(char* dst, unsigned long cap, const char* fmt, const int* tm)
{
    return (unsigned long)strftime(dst, cap, fmt, tm);
}
