/* PE32 kernel32 ReadFile / WriteFile transfer loop over a fake kernel that,
 * like the real one, moves at most 4096 bytes per file syscall. ReadFile is
 * the shipped function (kernel32_32_fs.c); WriteFile's transfer is the helper
 * it calls (kernel32_32_xfer.h). */
#include "w2a_c_check.h"

#include "k32_name_runtimes.h"

#include <stdlib.h>

typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

#define DUETOS_KERNEL32_32_INTERNAL_H 1
#define DUETOS_K32_32_FS_HOST_TEST 1 /* Duet32PipeState is below */
#define DUET32_XFER_ARG(p) ((unsigned long long)(unsigned long)(p))

/* Real handle values (generation << 12 | 0x100 + slot): slot 5 of generation 2
 * and slot 9 of generation 1. A hash of the value once put both on one lock. */
#define DISK_HANDLE 0x2105u
#define PIPE_HANDLE 0x1109u
#define DISK_CAP 16384u

static unsigned char g_disk[DISK_CAP];
static unsigned g_disk_size = 0;
static unsigned g_disk_pos = 0;
static unsigned g_pipe_bytes = 0;
static int g_reads = 0;
static int g_writes = 0;
static int g_fail_reads = 0;
static int g_fail_after_writes = -1; /* writes accepted before every later one fails */
static DWORD g_last_err = 0;
static void (*g_while_pipe_read_parks)(void) = 0; /* runs once, inside the pipe read */
static unsigned g_yields = 0;

static int Duet32IsFileHandle(HANDLE h)
{
    const unsigned raw = (unsigned)(unsigned long)h;
    return raw == DISK_HANDLE || raw == PIPE_HANDLE;
}

static unsigned clamp_stage(unsigned long long n)
{
    return n > 4096u ? 4096u : (unsigned)n;
}

static int disk_move(int is_write, unsigned char* buf, unsigned long long n, unsigned long long off)
{
    unsigned take = clamp_stage(n);
    if (is_write)
    {
        ++g_writes;
        if (g_fail_after_writes >= 0 && g_writes > g_fail_after_writes)
            return -1;
        if (off > g_disk_size || off >= DISK_CAP)
            return -1;
        if (take > DISK_CAP - off)
            take = (unsigned)(DISK_CAP - off);
        memcpy(g_disk + off, buf, take);
        if (off + take > g_disk_size)
            g_disk_size = (unsigned)(off + take);
        return (int)take;
    }
    ++g_reads;
    if (g_fail_reads)
        return -1;
    if (off >= g_disk_size)
        return 0;
    if (take > g_disk_size - off)
        take = (unsigned)(g_disk_size - off);
    memcpy(buf, g_disk + off, take);
    return (int)take;
}

static int fake_syscall(int nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                        unsigned long long a4, unsigned long long a5)
{
    if (nr == 20 /* SYS_FILE_OPEN */ || nr == 44 /* SYS_FILE_CREATE */ || nr == 151 /* SYS_FILE_QUERY_ATTRIBUTES */)
    {
        name_seen((const char*)(unsigned long)a1, a2 & 0x3FFFFFFFu);
        return -1;
    }
    if (nr == 3 /* SYS_YIELD: a transfer is waiting for a lock */)
    {
        /* One thread here, so a lock that is held now is held for ever. */
        if (++g_yields > 1000u)
        {
            printf("FAIL: a transfer waits on the lock of the parked pipe reader\n");
            exit(1);
        }
        return 0;
    }
    /* As fs::routing::FstatForProcess: a live pipe row succeeds with size 0. */
    if (nr == 24 /* SYS_FILE_FSTAT */)
    {
        unsigned long long size = a1 == DISK_HANDLE ? g_disk_size : 0u;
        if (a1 != DISK_HANDLE && a1 != PIPE_HANDLE)
            return -1;
        memcpy((void*)(unsigned long)a2, &size, sizeof(size));
        return 0;
    }
    if (a1 == PIPE_HANDLE && (nr == 21 || nr == 43))
    {
        unsigned take = clamp_stage(a3);
        if (nr == 43)
        {
            ++g_writes;
            return (int)take;
        }
        ++g_reads;
        if (g_while_pipe_read_parks != 0)
        {
            void (*const hook)(void) = g_while_pipe_read_parks;
            g_while_pipe_read_parks = 0;
            hook();
        }
        if (take > g_pipe_bytes) /* a second read of the empty pipe would block */
            take = g_pipe_bytes;
        memset((void*)(unsigned long)a2, 'p', take);
        g_pipe_bytes -= take;
        return (int)take;
    }
    if (a1 == DISK_HANDLE && (nr == 21 || nr == 43))
    {
        const int got = disk_move(nr == 43, (unsigned char*)(unsigned long)a2, a3, g_disk_pos);
        if (got > 0)
            g_disk_pos += (unsigned)got;
        return got;
    }
    if (a1 == DISK_HANDLE && (nr == 242 || nr == 243))
        return disk_move(nr == 243, (unsigned char*)(unsigned long)a2, a3, a4 | (a5 << 32));
    return 0;
}

static int duet_syscall0(int nr)
{
    return fake_syscall(nr, 0, 0, 0, 0, 0);
}
static int duet_syscall1(int nr, unsigned long long a1)
{
    return fake_syscall(nr, a1, 0, 0, 0, 0);
}
static int duet_syscall2(int nr, unsigned long long a1, unsigned long long a2)
{
    return fake_syscall(nr, a1, a2, 0, 0, 0);
}
static int duet_syscall3(int nr, unsigned long long a1, unsigned long long a2, unsigned long long a3)
{
    return fake_syscall(nr, a1, a2, a3, 0, 0);
}
static int duet_syscall4(int nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4)
{
    return fake_syscall(nr, a1, a2, a3, a4, 0);
}
static int duet_syscall5(int nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5)
{
    return fake_syscall(nr, a1, a2, a3, a4, a5);
}

/* As the kernel's PipeState op: type 1 is a disk file, 3 a pipe (read end here). */
int Duet32PipeState(unsigned h, void* buf, unsigned cap, unsigned out[4]);
int Duet32PipeState(unsigned h, void* buf, unsigned cap, unsigned out[4])
{
    (void)buf;
    (void)cap;
    if (h != DISK_HANDLE && h != PIPE_HANDLE)
        return -1;
    out[0] = h == PIPE_HANDLE ? 3u : 1u;
    out[1] = 0u;
    out[2] = h == PIPE_HANDLE ? g_pipe_bytes : 0u;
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
    g_last_err = err;
}

static unsigned char g_buf[10000];
static unsigned g_ov[5];

static void reset_disk(unsigned size)
{
    for (unsigned i = 0; i < DISK_CAP; ++i)
        g_disk[i] = (unsigned char)(i * 7u + 1u);
    g_disk_size = size;
    g_disk_pos = 0;
    g_reads = 0;
    g_writes = 0;
    g_fail_after_writes = -1;
    g_last_err = 0;
    memset(g_buf, 0, sizeof(g_buf));
    memset(g_ov, 0, sizeof(g_ov));
}

static void test_read_moves_the_whole_request(void)
{
    HANDLE h = (HANDLE)(unsigned long)DISK_HANDLE;
    DWORD got = 0;
    reset_disk(12000u);
    W2A_EXPECT(ReadFile(h, g_buf, sizeof(g_buf), &got, (void*)0) == 1);
    W2A_EXPECT(got == 10000u);
    W2A_EXPECT(memcmp(g_buf, g_disk, sizeof(g_buf)) == 0);

    reset_disk(12000u);
    g_ov[2] = 1000u; /* OVERLAPPED.Offset */
    W2A_EXPECT(ReadFile(h, g_buf, sizeof(g_buf), &got, g_ov) == 1);
    W2A_EXPECT(got == 10000u);
    W2A_EXPECT(memcmp(g_buf, g_disk + 1000, sizeof(g_buf)) == 0);
    W2A_EXPECT(g_disk_pos == 0u);

    /* End of file stops a short file and is still a success. */
    reset_disk(5000u);
    W2A_EXPECT(ReadFile(h, g_buf, sizeof(g_buf), &got, (void*)0) == 1);
    W2A_EXPECT(got == 5000u);
}

static void test_pipe_read_returns_what_is_there(void)
{
    DWORD got = 0;
    reset_disk(0u);
    g_pipe_bytes = 6u;
    W2A_EXPECT(ReadFile((HANDLE)(unsigned long)PIPE_HANDLE, g_buf, 4096u, &got, (void*)0) == 1);
    W2A_EXPECT(got == 6u);
    W2A_EXPECT(g_reads == 1);
}

static unsigned char g_other_buf[16];
static DWORD g_other_got = 0;

static void read_the_disk_file(void)
{
    W2A_EXPECT(ReadFile((HANDLE)(unsigned long)DISK_HANDLE, g_other_buf, sizeof(g_other_buf), &g_other_got, (void*)0) ==
               1);
}

/* A pipe reader can stay in the kernel for ever; no other handle may wait on it. */
static void test_parked_pipe_reader_blocks_no_other_handle(void)
{
    DWORD got = 0;
    reset_disk(100u);
    g_pipe_bytes = 1u;
    g_other_got = 0;
    g_while_pipe_read_parks = read_the_disk_file;
    W2A_EXPECT(ReadFile((HANDLE)(unsigned long)PIPE_HANDLE, g_buf, 8u, &got, (void*)0) == 1);
    W2A_EXPECT(got == 1u);
    W2A_EXPECT(g_other_got == sizeof(g_other_buf));
    W2A_EXPECT(memcmp(g_other_buf, g_disk, sizeof(g_other_buf)) == 0);
}

static void test_write_moves_the_whole_request(void)
{
    reset_disk(0u);
    for (unsigned i = 0; i < sizeof(g_buf); ++i)
        g_buf[i] = (unsigned char)(i * 3u);
    W2A_EXPECT(Duet32FileTransfer(1, DISK_HANDLE, g_buf, sizeof(g_buf), 0, 0ULL) == 10000);
    W2A_EXPECT(g_disk_size == 10000u && memcmp(g_disk, g_buf, sizeof(g_buf)) == 0);

    reset_disk(2000u);
    for (unsigned i = 0; i < sizeof(g_buf); ++i)
        g_buf[i] = (unsigned char)(i * 5u);
    W2A_EXPECT(Duet32FileTransfer(1, DISK_HANDLE, g_buf, sizeof(g_buf), 1, 100ULL) == 10000);
    W2A_EXPECT(memcmp(g_disk + 100, g_buf, sizeof(g_buf)) == 0);

    /* A pipe write completes the buffer too. */
    W2A_EXPECT(Duet32FileTransfer(1, PIPE_HANDLE, g_buf, sizeof(g_buf), 0, 0ULL) == 10000);

    /* A failure after progress reports the progress; with none, it fails. */
    reset_disk(0u);
    g_fail_after_writes = 1;
    W2A_EXPECT(Duet32FileTransfer(1, DISK_HANDLE, g_buf, sizeof(g_buf), 0, 0ULL) == 4096);
    reset_disk(0u);
    g_fail_after_writes = 0;
    W2A_EXPECT(Duet32FileTransfer(1, DISK_HANDLE, g_buf, sizeof(g_buf), 0, 0ULL) == -1);
}

static void test_read_failure_sets_last_error(void)
{
    DWORD got = 77u;
    reset_disk(100u);
    g_disk_pos = 0;
    W2A_EXPECT(ReadFile((HANDLE)(unsigned long)DISK_HANDLE, g_buf, 10u, &got, (void*)0) == 1);
    g_ov[3] = 0x80000000u; /* offset far past the end reads nothing */
    W2A_EXPECT(ReadFile((HANDLE)(unsigned long)DISK_HANDLE, g_buf, 10u, &got, g_ov) == 0);
    W2A_EXPECT(g_last_err == 38u /* ERROR_HANDLE_EOF */);

    g_fail_reads = 1;
    g_last_err = 0;
    W2A_EXPECT(ReadFile((HANDLE)(unsigned long)DISK_HANDLE, g_buf, 10u, &got, (void*)0) == 0);
    W2A_EXPECT(got == 0u && g_last_err == 5u /* ERROR_ACCESS_DENIED */);
    g_fail_reads = 0;
}

static void name_open(const char* name)
{
    (void)CreateFileA(name, 0x80000000u, 1u, (void*)0, 3u, 0u, (HANDLE)0);
}
static void name_create(const char* name)
{
    (void)CreateFileA(name, 0x40000000u, 0u, (void*)0, 2u, 0u, (HANDLE)0);
}
static void name_attributes(const char* name)
{
    (void)GetFileAttributesA(name);
}
static void no_reset(void) {}
/* Every name means the file the PE32+ kernel32 takes it for. */
static void test_names(void)
{
    static const RuntimeCall kCalls[] = {{"CreateFileA open", name_open, 0, 0, 0},
                                         {"CreateFileA create", name_create, 0, 0, 0},
                                         {"GetFileAttributesA", name_attributes, 1, 0, 0}};
    check_runtime_names(kCalls, 3, DUET_PROCESS_DIRECTORY_SLOT, no_reset);
}

int main(void)
{
    test_read_moves_the_whole_request();
    test_pipe_read_returns_what_is_there();
    test_write_moves_the_whole_request();
    test_read_failure_sets_last_error();
    test_parked_pipe_reader_blocks_no_other_handle();
    test_names();
    return w2a_finish("dp_win32_kernel32_32_fs");
}
