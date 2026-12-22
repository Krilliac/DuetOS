/* PE32 ReadFile on a pipe (kernel32_32_fs.c).
 *
 * A pipe has no position, so the kernel refuses the positional read that an
 * OVERLAPPED normally turns into; the DLL must read the stream instead. When
 * the writer has gone and the pipe is empty, ReadFile fails with broken pipe.
 *
 * The DLL passes pointers as 32-bit values, so the buffer sits below 4 GiB. */
#define _GNU_SOURCE 1 /* MAP_32BIT */
#include "w2a_c_check.h"

#include <sys/mman.h>

#define DUETOS_K32_32_FS_HOST_TEST 1
#define DUETOS_KERNEL32_32_INTERNAL_H 1
#define DUET32_FILE_IO_YIELD() ((void)0)

typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

static int g_len = 0;
static int g_writer_open = 1;
static int g_parked = 0;

static inline int Duet32IsFileHandle(HANDLE h)
{
    return (unsigned)(unsigned long)h == 0x1100u;
}

static int fake_read(unsigned long long dst, unsigned long long n)
{
    if (g_len == 0 && g_writer_open)
    {
        ++g_parked;
        return -1;
    }
    const int got = (unsigned long long)g_len < n ? g_len : (int)n;
    memset((void*)(unsigned long)dst, 'p', (size_t)got);
    g_len -= got;
    return got;
}

static int duet_syscall0(unsigned nr)
{
    (void)nr;
    return 0;
}
static int duet_syscall1(unsigned nr, unsigned long long a1)
{
    (void)nr;
    (void)a1;
    return 0;
}
static int duet_syscall2(unsigned nr, unsigned long long a1, unsigned long long a2)
{
    (void)nr;
    (void)a1;
    (void)a2;
    return -1;
}
static int g_flushes = 0;
static int g_flush_rv = 0;
BOOL FlushFileBuffers(HANDLE hFile);
static int duet_syscall3(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3)
{
    (void)a1;
    return nr == 21u /* SYS_FILE_READ */ ? fake_read(a2, a3) : -1;
}
static int duet_syscall4(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4)
{
    (void)nr;
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    return -1;
}
static int duet_syscall5(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5)
{
    (void)a2;
    (void)a3;
    (void)a4;
    (void)a5;
    g_flushes += nr == 240u && a1 == 18u; /* kWin32ExtPipeFlush */
    if (nr == 240u && a1 == 18u)
        return g_flush_rv;
    return nr == 240u ? 0 : -1; /* 242: a pipe has no position */
}

/* The kernel's answer about a handle: {FILE_TYPE_*, flags (1 write end, 2 the
 * other side has gone), bytes available, bytes copied}. */
int Duet32PipeState(unsigned h, void* buf, unsigned cap, unsigned out[4]);
int Duet32PipeState(unsigned h, void* buf, unsigned cap, unsigned out[4])
{
    (void)h;
    (void)buf;
    (void)cap;
    out[0] = 3u;
    out[1] = g_writer_open ? 0u : 2u;
    out[2] = (unsigned)g_len;
    out[3] = 0u;
    return 0;
}

#define __declspec(x)
#define __stdcall
#include "../../userland/libs/kernel32_32/kernel32_32_fs.c"
#undef __stdcall
#undef __declspec

void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}

int main(void)
{
    const HANDLE h = (HANDLE)0x1100;
    unsigned ov[5] = {0};
    DWORD n = 0u;
    unsigned char* low =
        (unsigned char*)mmap((void*)0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    W2A_EXPECT(low != MAP_FAILED);
    if (low == MAP_FAILED)
        return w2a_finish("kernel32_32_pipe");

    g_len = 6;
    W2A_EXPECT(ReadFile(h, low, 4096u, &n, (void*)0) != 0 && n == 6u && low[5] == 'p');
    g_len = 3;
    W2A_EXPECT(ReadFile(h, low, 4096u, &n, ov) != 0 && n == 3u && ov[0] == 0u && ov[1] == 3u);

    g_writer_open = 0;
    g_w2a_last_error = 0u;
    W2A_EXPECT(ReadFile(h, low, 4096u, &n, (void*)0) == 0 && n == 0u && g_w2a_last_error == 109u);
    g_w2a_last_error = 0u;
    W2A_EXPECT(ReadFile(h, low, 4096u, &n, ov) == 0 && ov[0] == 0xC000014Bu && g_w2a_last_error == 109u);
    W2A_EXPECT(g_parked == 0);

    W2A_EXPECT(FlushFileBuffers(h) != 0 && g_flushes == 1);
    g_flush_rv = 1;
    g_w2a_last_error = 0u;
    W2A_EXPECT(FlushFileBuffers(h) == 0 && g_w2a_last_error == 109u);
    return w2a_finish("kernel32_32_pipe");
}
