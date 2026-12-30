/* Deep Pass FIX-dp-win32-libs (db:s63:00, db:s63:01, gm:s63:00, db:s61:02):
 *  - db:s63:01 + gm:s63:00: ucrtbase!fopen("w") truncates in place without
 *    unlinking; on truncate failure it preserves original file with 0 unlinks.
 *  - db:s63:00 + gm:s63:00: relative fopen("w") & remove() target the actual
 *    relative path first instead of silently retargeting "/disk/0/<rel>".
 *  - db:s61:02: over-long paths (>260 bytes) fail closed with 0 syscalls. */
#define _GNU_SOURCE 1
#include "dp_win32_int80_trap.h"

#include "w2a_c_check.h"

#include "k32_name_runtimes.h"

#define CRTP_EXPECT(cond, format)                                                                                      \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            printf("FAIL: %s\n", format);                                                                              \
            ++g_w2a_failures;                                                                                          \
        }                                                                                                              \
    } while (0)
#include "crt_string_precision_cases.h"

extern int dp_ucrt_format(char* out, int cap, const char* fmt, ...);
extern int dp_ucrt_wformat(unsigned short* out, int cap, const unsigned short* fmt, ...);

#include <stdlib.h>

extern void* dp_ucrt_fopen(const char* path, const char* mode);
extern int dp_ucrt_fclose(void* f);
extern int dp_ucrt_remove(const char* path);
extern int dp_ucrt_open(const char* path, int oflag);
extern int dp_ucrt_errno(void);
extern void* dp_ucrt_wfopen(const unsigned short* path, const unsigned short* mode);
extern int dp_ucrt_wopen(const unsigned short* path, int oflag);
extern int dp_ucrt_wstat64(const unsigned short* path, void* st);
extern int dp_ucrt_wstat64i32(const unsigned short* path, void* st);
extern int dp_ucrt_puts(const char* s);
extern unsigned long long dp_ucrt_fwrite_stdout(const void* p, unsigned long long n);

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
static int g_seek_end_calls = 0;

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
    name_seen(p, (unsigned long long)len);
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
    if (whence == 2)
        ++g_seek_end_calls;
    return 0;
}

long long dp_ucrt_mock_unlink(const char* p, long long len)
{
    name_seen(p, (unsigned long long)len);
    ++g_unlink_calls;
    int idx = find_file(p, len);
    if (idx < 0)
        return -1;
    g_files[idx].used = 0;
    return 0;
}

long long dp_ucrt_mock_create(const char* p, long long len)
{
    name_seen(p, (unsigned long long)len);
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

    /* 3. A relative name is the file in the current directory, never one of that
     *    name in the RAM file system. */
    reset_vfs();
    seed_file("local.cfg", "ram-v1");
    seed_file("/disk/0/local.cfg", "disk0-v1");
    f = dp_ucrt_fopen("local.cfg", "wb");
    W2A_EXPECT(f != (void*)0);
    W2A_EXPECT(g_unlink_calls == 0);
    if (f)
        dp_ucrt_fclose(f);
    int li = find_file("local.cfg", 9);
    int di = find_file("/disk/0/local.cfg", 17);
    W2A_EXPECT(li >= 0 && strcmp(g_files[li].data, "ram-v1") == 0);
    W2A_EXPECT(di >= 0 && g_files[di].len == 0u);

    /* 4. The same for remove, and a miss tries no second name. */
    reset_vfs();
    seed_file("local.cfg", "ram");
    seed_file("/disk/0/local.cfg", "disk0");
    seed_file("only_ram.cfg", "ram-only");
    W2A_EXPECT(dp_ucrt_remove("local.cfg") == 0);
    W2A_EXPECT(find_file("local.cfg", 9) >= 0);
    W2A_EXPECT(find_file("/disk/0/local.cfg", 17) < 0);
    W2A_EXPECT(dp_ucrt_remove("only_ram.cfg") == -1);
    W2A_EXPECT(find_file("only_ram.cfg", 12) >= 0);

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

/* A wide name that has no byte form, or does not fit, names no file: masking
 * U+0142 to 'B' or cutting the name would act on another one. */
static void test_wide_names_are_not_substituted(void)
{
    static const unsigned short kPlain[] = {'C', ':', '\\', 'B', '.', 't', 'x', 't', 0};
    static const unsigned short kNoByte[] = {'C', ':', '\\', 0x0142, '.', 't', 'x', 't', 0};
    reset_vfs();
    seed_file("/disk/0/B.txt", "precious");
    const int other = find_file("/disk/0/B.txt", 13);
    W2A_EXPECT(dp_ucrt_wopen(kNoByte, 0x0302 /* _O_CREAT | _O_TRUNC | _O_RDWR */) == -1);
    static const unsigned short kWrite[] = {'w', 0};
    unsigned char st[56];
    W2A_EXPECT(dp_ucrt_wfopen(kNoByte, kWrite) == (void*)0 && dp_ucrt_errno() == 2);
    W2A_EXPECT(dp_ucrt_wstat64(kNoByte, st) == -1);
    W2A_EXPECT(dp_ucrt_wstat64i32(kNoByte, st) == -1);
    W2A_EXPECT(g_files[other].len == 8u);
    W2A_EXPECT(g_open_calls == 0 && g_create_calls == 0);

    /* The buffer's worth of units names another file, the whole name does not. */
    unsigned short longer[512 + 1];
    char cut[256];
    const int skip = 512 - 256;
    for (int i = 0; i < 512; ++i)
        longer[i] = i < skip ? ((i & 1) ? '\\' : '.') : 'a';
    longer[512] = 0;
    memset(cut, 'a', sizeof(cut) - 1);
    cut[255] = '\0';
    seed_file(cut, "precious");
    const int cut_file = find_file(cut, 255);
    W2A_EXPECT(dp_ucrt_wopen(longer, 0x0302) == -1);
    W2A_EXPECT(dp_ucrt_wfopen(longer, kWrite) == (void*)0);
    W2A_EXPECT(dp_ucrt_wstat64(longer, st) == -1);
    W2A_EXPECT(dp_ucrt_wstat64i32(longer, st) == -1);
    W2A_EXPECT(cut_file >= 0 && g_files[cut_file].len == 8u);

    W2A_EXPECT(dp_ucrt_wopen(kPlain, 0) >= 0);
}

/* _O_EXCL refuses an existing file; _O_TRUNC and _O_APPEND count without
 * _O_CREAT, and _O_TRUNC only with write access. */
static void test_open_flags(void)
{
    reset_vfs();
    seed_file("/disk/0/f.txt", "precious");
    const int f = find_file("/disk/0/f.txt", 13);
    W2A_EXPECT(dp_ucrt_open("C:\\f.txt", 0x0702 /* CREAT | TRUNC | EXCL | RDWR */) == -1);
    W2A_EXPECT(dp_ucrt_errno() == 17 /* EEXIST */);
    W2A_EXPECT(g_files[f].len == 8u && g_handles[0].open == 0);
    W2A_EXPECT(dp_ucrt_open("C:\\fresh.txt", 0x0502 /* CREAT | EXCL | RDWR */) >= 0);
    W2A_EXPECT(dp_ucrt_open("C:\\f.txt", 0x0200 /* TRUNC | RDONLY */) >= 0);
    W2A_EXPECT(g_files[f].len == 8u);
    g_seek_end_calls = 0;
    W2A_EXPECT(dp_ucrt_open("C:\\f.txt", 0x000A /* APPEND | RDWR */) >= 0);
    W2A_EXPECT(g_seek_end_calls == 1);
    W2A_EXPECT(dp_ucrt_open("C:\\f.txt", 0x0202 /* TRUNC | RDWR */) >= 0);
    W2A_EXPECT(g_files[f].len == 0u);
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
    static char text[10001];
    memset(text, 'x', sizeof(text) - 1);
    g_int80_returned = 0;
    g_int80_write_bytes = 0;
    W2A_EXPECT(dp_ucrt_write(1, text, 10000) == 10000);
    W2A_EXPECT(g_int80_returned == 3 && g_int80_write_bytes == 10000);
    g_int80_write_bytes = 0;
    W2A_EXPECT(dp_ucrt_fwrite_stdout(text, 10000) == 10000);
    W2A_EXPECT(g_int80_write_bytes == 10000);
    g_int80_write_bytes = 0;
    W2A_EXPECT(dp_ucrt_puts(text) >= 0);
    W2A_EXPECT(g_int80_write_bytes == 10001);
}

static void test_string_precision(void)
{
    crtp_narrow_cases(dp_ucrt_format, CRTP_STAR | CRTP_NUL_TEXT);
    crtp_wide_cases(dp_ucrt_wformat, CRTP_STAR | CRTP_NUL_TEXT);
}

/* Every name means the file kernel32 takes it for. */
extern char* dp_ucrt_directory_slot(void);
static void name_fopen_r(const char* name)
{
    (void)dp_ucrt_fopen(name, "rb");
}
static void name_fopen_w(const char* name)
{
    void* const f = dp_ucrt_fopen(name, "wb");
    if (f)
        dp_ucrt_fclose(f);
}
static void name_open(const char* name)
{
    (void)dp_ucrt_open(name, 0);
}
static void name_remove(const char* name)
{
    (void)dp_ucrt_remove(name);
}
static void test_names(void)
{
    static const RuntimeCall kCalls[] = {{"fopen_r", name_fopen_r, 0, 0, 0},
                                         {"fopen_w", name_fopen_w, 0, 0, 0},
                                         {"open", name_open, 0, 0, 0},
                                         {"remove", name_remove, 0, 0, 0}};
    check_runtime_names(kCalls, (int)(sizeof(kCalls) / sizeof(kCalls[0])), dp_ucrt_directory_slot(), reset_vfs);
}

int main(void)
{
    test_ucrt_in_place_truncate_and_relative_paths();
    test_wide_names_are_not_substituted();
    test_open_flags();
    test_crt_exit_ends_the_process();
    test_crt_invalid_parameter_ends_the_process();
    test_console_write_is_chunked();
    test_string_precision();
    test_names();
    return w2a_finish("dp_win32_ucrtbase");
}
