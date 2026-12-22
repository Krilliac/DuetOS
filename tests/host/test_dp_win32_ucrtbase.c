/* Deep Pass FIX-dp-win32-libs (db:s63:00, db:s63:01, gm:s63:00, db:s61:02):
 *  - db:s63:01 + gm:s63:00: ucrtbase!fopen("w") truncates in place without
 *    unlinking; on truncate failure it preserves original file with 0 unlinks.
 *  - db:s63:00 + gm:s63:00: relative fopen("w") & remove() target the actual
 *    relative path first instead of silently retargeting "/disk/0/<rel>".
 *  - db:s61:02: over-long paths (>260 bytes) fail closed with 0 syscalls. */
#define _GNU_SOURCE 1
#include "dp_win32_int80_trap.h"

#include "w2a_c_check.h"

#include <stdlib.h>

extern void* dp_ucrt_fopen(const char* path, const char* mode);
extern int dp_ucrt_fclose(void* f);
extern int dp_ucrt_remove(const char* path);

typedef struct
{
    int used;
    char path[320];
    char data[64];
    size_t len;
} UcFile;

typedef struct
{
    int open;
    int file_idx;
} UcHandle;

static UcFile g_files[16];
static UcHandle g_handles[16];
static int g_open_calls = 0;
static int g_create_calls = 0;
static int g_unlink_calls = 0;
static int g_truncate_calls = 0;
static int g_fail_truncate = 0;

static void reset_vfs(void)
{
    memset(g_files, 0, sizeof(g_files));
    memset(g_handles, 0, sizeof(g_handles));
    g_open_calls = 0;
    g_create_calls = 0;
    g_unlink_calls = 0;
    g_truncate_calls = 0;
    g_fail_truncate = 0;
}

static int find_file(const char* p, long long len)
{
    for (int i = 0; i < 16; ++i)
    {
        if (g_files[i].used && (long long)strlen(g_files[i].path) == len &&
            memcmp(g_files[i].path, p, (size_t)len) == 0)
            return i;
    }
    return -1;
}

static void seed_file(const char* p, const char* data)
{
    for (int i = 0; i < 16; ++i)
    {
        if (!g_files[i].used)
        {
            g_files[i].used = 1;
            strncpy(g_files[i].path, p, sizeof(g_files[i].path) - 1u);
            g_files[i].len = strlen(data);
            memcpy(g_files[i].data, data, g_files[i].len + 1u);
            return;
        }
    }
}

static long long alloc_handle(int fidx)
{
    for (int i = 0; i < 16; ++i)
    {
        if (!g_handles[i].open)
        {
            g_handles[i].open = 1;
            g_handles[i].file_idx = fidx;
            return (long long)((1ULL << 12) | (0x100ULL + (unsigned long long)i));
        }
    }
    return -1;
}

static int handle_to_slot(long long h)
{
    unsigned long long raw = (unsigned long long)h;
    unsigned long long tag = raw & 0xFFFULL;
    if ((raw >> 12) == 0 || tag < 0x100ULL || tag >= 0x110ULL)
        return -1;
    int slot = (int)(tag - 0x100ULL);
    return g_handles[slot].open ? slot : -1;
}

long long dp_ucrt_mock_heap_alloc(long long sz)
{
    return (long long)(unsigned long long)calloc(1u, (size_t)(sz > 0 ? sz : 1));
}
void dp_ucrt_mock_heap_free(void* p)
{
    free(p);
}

long long dp_ucrt_mock_open(const char* p, long long len)
{
    ++g_open_calls;
    int idx = find_file(p, len);
    if (idx < 0)
        return -1;
    return alloc_handle(idx);
}

long long dp_ucrt_mock_close(long long h)
{
    int slot = handle_to_slot(h);
    if (slot >= 0)
        g_handles[slot].open = 0;
    return 0;
}

long long dp_ucrt_mock_seek(long long h, long long off, long long whence)
{
    (void)h;
    (void)off;
    (void)whence;
    return 0;
}

long long dp_ucrt_mock_unlink(const char* p, long long len)
{
    ++g_unlink_calls;
    int idx = find_file(p, len);
    if (idx < 0)
        return -1;
    g_files[idx].used = 0;
    return 0;
}

long long dp_ucrt_mock_create(const char* p, long long len)
{
    ++g_create_calls;
    if (find_file(p, len) >= 0)
        return -1;
    for (int i = 0; i < 16; ++i)
    {
        if (!g_files[i].used)
        {
            g_files[i].used = 1;
            size_t n = (size_t)len < sizeof(g_files[i].path) - 1u ? (size_t)len : sizeof(g_files[i].path) - 1u;
            memcpy(g_files[i].path, p, n);
            g_files[i].path[n] = '\0';
            g_files[i].len = 0;
            g_files[i].data[0] = '\0';
            return alloc_handle(i);
        }
    }
    return -1;
}

long long dp_ucrt_mock_truncate(long long h, long long sz)
{
    ++g_truncate_calls;
    if (g_fail_truncate)
        return -1;
    int slot = handle_to_slot(h);
    if (slot < 0 || sz < 0)
        return -1;
    int fidx = g_handles[slot].file_idx;
    g_files[fidx].len = (size_t)sz;
    g_files[fidx].data[0] = '\0';
    return 0;
}

long long dp_ucrt_mock_query_attrs(const char* p, long long len, void* info, long long cap)
{
    if (info && cap > 0)
        memset(info, 0, (size_t)cap);
    return find_file(p, len) >= 0 ? 0 : -1;
}

static void test_ucrt_in_place_truncate_and_relative_paths(void)
{
    /* 1. Existing file truncates in place without unlink/create. */
    reset_vfs();
    seed_file("/disk/0/data.bin", "keepme");
    void* f = dp_ucrt_fopen("C:\\data.bin", "wb");
    W2A_EXPECT(f != (void*)0);
    W2A_EXPECT(g_truncate_calls == 1);
    W2A_EXPECT(g_unlink_calls == 0);
    W2A_EXPECT(g_create_calls == 0);
    if (f)
        dp_ucrt_fclose(f);

    /* 2. Truncate error preserves existing file with 0 unlinks. */
    reset_vfs();
    seed_file("/disk/0/data.bin", "keepme");
    g_fail_truncate = 1;
    f = dp_ucrt_fopen("C:\\data.bin", "wb");
    W2A_EXPECT(f == (void*)0);
    W2A_EXPECT(g_unlink_calls == 0);
    int idx = find_file("/disk/0/data.bin", 16);
    W2A_EXPECT(idx >= 0 && strcmp(g_files[idx].data, "keepme") == 0);

    /* 3. Relative fopen("w") modifies "local.cfg", not "/disk/0/local.cfg". */
    reset_vfs();
    seed_file("local.cfg", "local-v1");
    seed_file("/disk/0/local.cfg", "disk0-v1");
    f = dp_ucrt_fopen("local.cfg", "wb");
    W2A_EXPECT(f != (void*)0);
    W2A_EXPECT(g_unlink_calls == 0);
    if (f)
        dp_ucrt_fclose(f);
    int li = find_file("local.cfg", 9);
    int di = find_file("/disk/0/local.cfg", 17);
    W2A_EXPECT(li >= 0 && g_files[li].len == 0u);
    W2A_EXPECT(di >= 0 && strcmp(g_files[di].data, "disk0-v1") == 0);

    /* 4. remove("local.cfg") deletes "local.cfg" first, leaving "/disk/0/local.cfg" intact;
     *    remove("only_d0.cfg") falls back to "/disk/0/only_d0.cfg". */
    reset_vfs();
    seed_file("local.cfg", "local");
    seed_file("/disk/0/local.cfg", "disk0");
    seed_file("/disk/0/only_d0.cfg", "disk0-only");
    W2A_EXPECT(dp_ucrt_remove("local.cfg") == 0);
    W2A_EXPECT(find_file("local.cfg", 9) < 0);
    W2A_EXPECT(find_file("/disk/0/local.cfg", 17) >= 0);

    W2A_EXPECT(dp_ucrt_remove("only_d0.cfg") == 0);
    W2A_EXPECT(find_file("/disk/0/only_d0.cfg", 19) < 0);

    /* 5. Over-long path (>260 bytes) fails closed for both fopen and remove. */
    reset_vfs();
    char long_path[300];
    long_path[0] = 'C';
    long_path[1] = ':';
    long_path[2] = '\\';
    for (int i = 3; i < 290; ++i)
        long_path[i] = 'z';
    long_path[290] = '\0';
    W2A_EXPECT(dp_ucrt_fopen(long_path, "wb") == (void*)0);
    W2A_EXPECT(dp_ucrt_remove(long_path) != 0);
    W2A_EXPECT(g_open_calls == 0 && g_create_calls == 0 && g_unlink_calls == 0);
}

/* exit, _exit, abort and terminate end the process, not just the thread. */
#include <setjmp.h>
static jmp_buf g_exit_jmp;
static int g_exit_calls = 0;
static unsigned int g_exit_code = 0;

void dp_ucrt_mock_process_exit(unsigned int code)
{
    ++g_exit_calls;
    g_exit_code = code;
    longjmp(g_exit_jmp, 1);
}

extern void dp_ucrt_call_exit(int which, int code);

static void test_crt_exit_ends_the_process(void)
{
    static const unsigned int want[4] = {7u, 7u, 3u, 3u};
    setvbuf(stdout, (char*)0, _IONBF, 0);
    for (volatile int which = 0; which < 4; ++which)
    {
        g_exit_code = 0;
        if (setjmp(g_exit_jmp) == 0)
            dp_ucrt_call_exit(which, 7);
        W2A_EXPECT(g_exit_calls == which + 1);
        W2A_EXPECT(g_exit_code == want[which]);
    }
}

/* The invalid-parameter abort is process-fatal too. It runs under the int 0x80
 * trap, so a raw SYS_EXIT is reported instead of crashing the test. */
static void test_crt_invalid_parameter_ends_the_process(void)
{
    g_exit_calls = 0;
    g_exit_code = 0;
    g_int80_nr = -1;
    W2A_EXPECT(dp_int80_trap_install() == 0);
    if (sigsetjmp(g_int80_back, 1) == 0 && setjmp(g_exit_jmp) == 0)
        dp_ucrt_call_exit(4, 0);
    W2A_EXPECT(g_int80_nr == -1);
    W2A_EXPECT(g_exit_calls == 1);
    W2A_EXPECT(g_exit_code == 0xC000000Du);
}

/* SYS_WRITE takes at most 4096 bytes a call. Runs after the trap above is
 * installed. */
extern int dp_ucrt_write(int fd, const void* buf, unsigned cnt);

static void test_console_write_is_chunked(void)
{
    static char text[10000];
    memset(text, 'x', sizeof(text));
    g_int80_returned = 0;
    W2A_EXPECT(dp_ucrt_write(1, text, sizeof(text)) == (int)sizeof(text));
    W2A_EXPECT(g_int80_returned == 3);
}

int main(void)
{
    test_ucrt_in_place_truncate_and_relative_paths();
    test_crt_exit_ends_the_process();
    test_crt_invalid_parameter_ends_the_process();
    test_console_write_is_chunked();
    return w2a_finish("dp_win32_ucrtbase");
}
