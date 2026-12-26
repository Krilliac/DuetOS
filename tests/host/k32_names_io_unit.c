/* kernel32_io.c (CreateFile) for test_k32_names.c. */
#include <stdlib.h>
#include <string.h>

#include "k32_names_mock.h"

#define DUETOS_K32_IO_HOST_TEST 1

static const long long kHandle = (1LL << 12) | 0x100LL;

static long long kernel32_raw_sys_file_fstat(unsigned long long raw, long long* size_out)
{
    (void)raw;
    *size_out = 0;
    return 0;
}
static long long k32_io_sys_file_read(unsigned long long h, void* buf, unsigned long long n)
{
    (void)h;
    (void)buf;
    (void)n;
    return 0;
}
static long long k32_io_sys_file_write(unsigned long long h, const void* buf, unsigned long long n)
{
    (void)h;
    (void)buf;
    return (long long)n;
}
static long long win32_file_xfer_at(long long nr, unsigned long long h, const void* buf, unsigned long long n,
                                    unsigned long long off)
{
    (void)nr;
    (void)h;
    (void)buf;
    (void)n;
    (void)off;
    return 0;
}
static long long k32_io_sys_create_pipe(unsigned long long* read_h, unsigned long long* write_h)
{
    (void)read_h;
    (void)write_h;
    return -1;
}
static long long k32_io_sys_file_truncate(long long h, long long size)
{
    (void)h;
    (void)size;
    return 0;
}
static long long k32_io_sys_named_pipe_open(const char* name, int name_len)
{
    (void)name;
    (void)name_len;
    return -1;
}
static long long k32_io_sys_query_attrs(const char* path, int path_len, unsigned char* fni, long long cap)
{
    (void)cap;
    return name_query(path, path_len, fni);
}
static long long k32_io_sys_file_open(const char* path, unsigned long long flags_len, unsigned int desired_access,
                                      unsigned int share_mode)
{
    const int len = (int)(flags_len & 0x3FFFFFFFULL);
    (void)desired_access;
    (void)share_mode;
    name_log(path, len);
    return g_world == kFileExists ? kHandle : -1;
}
static long long k32_io_sys_file_create(const char* path, int path_len)
{
    name_log(path, path_len);
    if (g_world != kNothingExists)
        return -1;
    g_world = kFileExists; /* CreateFile opens what it has made */
    return kHandle;
}
static long long kernel32_raw_sys_dir_open(const char* path)
{
    name_log_string(path);
    return g_world == kDirectoryExists ? 5 : -1;
}
static long long k32_io_sys_process_open(unsigned int pid)
{
    (void)pid;
    return 0;
}
static long long k32_io_sys_thread_open(unsigned int tid)
{
    (void)tid;
    return 0;
}

#define __declspec(x)
#define __stdcall
#define asm __asm__
#include "../../userland/libs/kernel32/kernel32_io.c"

void kernel32_timer_closed(HANDLE h)
{
    (void)h;
}
