/* kernel32_fs.c for test_k32_names.c. */
#include <stdlib.h>
#include <string.h>

#include "k32_names_mock.h"

#define DUETOS_K32_FS_HOST_TEST 1

static int g_listed = 0;
static long long DirOpenSyscall(const char* path)
{
    g_listed = 0;
    name_log_string(path);
    return 5;
}
static long long DirNextSyscall(long long handle, void* report)
{
    (void)handle;
    if (g_listed++ != 0)
        return 0;
    memset(report, 0, 96u);
    strncpy((char*)report, g_listed_name, 63u);
    return 1;
}
static void k32_fs_sys_close(long long handle)
{
    (void)handle;
}
static long long k32_fs_sys_unlink(const char* kpath, int len)
{
    name_log(kpath, len);
    return 0;
}
static long long k32_fs_sys_rename(const char* ksrc, int slen, const char* kdst, int dlen)
{
    name_log(ksrc, slen);
    name_log(kdst, dlen);
    return 0;
}
static long long k32_fs_sys_mkdir(const char* kpath, int len)
{
    name_log(kpath, len);
    return 0;
}
static long long k32_fs_sys_rmdir(const char* kpath, int len)
{
    name_log(kpath, len);
    return 0;
}
static long long QueryAttrsSyscall(const char* kpath, int len, unsigned char* info56)
{
    return name_query(kpath, len, info56);
}
static long long SetModeSyscall(const char* kpath, int len, unsigned clear_bits, unsigned set_bits)
{
    (void)clear_bits;
    (void)set_bits;
    name_log(kpath, len);
    return 0;
}

struct ProcessSpawnStdio_t;
struct ProcessSpawnThreadOut_t;
static long long k32_fs_sys_spawn(const char* path, long long spawn_flags, int have_bundle,
                                  const struct ProcessSpawnStdio_t* bundle, long long has_cmdline,
                                  long long cmdline_arg, int use_ex, long long has_cwd, const char* cwd_ptr,
                                  long long want_thread, struct ProcessSpawnThreadOut_t* thread_out)
{
    (void)spawn_flags;
    (void)have_bundle;
    (void)bundle;
    (void)has_cmdline;
    (void)cmdline_arg;
    (void)use_ex;
    (void)has_cwd;
    (void)want_thread;
    (void)thread_out;
    if (!g_log_spawn_directory)
        name_log_string(path);
    else
        name_log_full(cwd_ptr);
    return 100LL;
}

#define __declspec(x)
#include "../../userland/libs/kernel32/kernel32_fs.c"
