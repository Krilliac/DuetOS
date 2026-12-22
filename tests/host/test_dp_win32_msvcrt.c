/* Deep Pass FIX-dp-win32-libs (dual:s61:0+3, db:s61:01, db:s61:02):
 *  - dual:s61:0+3: msvcrt!fopen("w") on an existing file must truncate in place
 *    via SYS_FILE_TRUNCATE without unlinking or recreating the file; on truncate
 *    failure it must return NULL with the original file intact and 0 unlinks.
 *  - db:s61:01: relative fopen("rel.txt", "w") when "rel.txt" exists must
 *    truncate "rel.txt" and must NOT create/unlink "/disk/0/rel.txt".
 *  - db:s61:02: over-long paths (>260 bytes) must fail closed with 0 syscalls. */
#define _GNU_SOURCE 1
#include "dp_win32_int80_trap.h"

#include "w2a_c_check.h"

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

extern int dp_msvcrt_format(char* out, int cap, const char* fmt, ...);
extern int dp_msvcrt_wformat(unsigned short* out, int cap, const unsigned short* fmt, ...);

#include <stdlib.h>

extern void* dp_msvcrt_fopen(const char* path, const char* mode);
extern int dp_msvcrt_fclose(void* f);
extern int dp_msvcrt_remove(const char* path);
extern int dp_msvcrt_open(const char* path, int oflag);
extern int dp_msvcrt_wopen(const unsigned short* path, int oflag);
extern void* dp_msvcrt_wfopen(const unsigned short* path, const unsigned short* mode);
extern int dp_msvcrt_errno(void);
extern int dp_msvcrt_write(int fd, const void* buf, unsigned cnt);
extern int dp_msvcrt_puts(const char* s);
extern int dp_msvcrt_cputs(const char* s);
extern unsigned long long dp_msvcrt_fwrite_stdout(const void* p, unsigned long long n);

typedef struct
{
    int used;
    int locked;
    char path[320];
    char data[64];
    size_t len;
} MvFile;

typedef struct
{
    int open;
    int file_idx;
} MvHandle;

static MvFile g_files[16];
static MvHandle g_handles[16];
static int g_open_calls = 0;
static int g_create_calls = 0;
static int g_unlink_calls = 0;
static int g_truncate_calls = 0;
static int g_fail_create = 0;
static int g_fail_truncate = 0;
static int g_seek_end_calls = 0;
static int g_fail_create_rel = 0;

static void reset_vfs(void)
{
    memset(g_files, 0, sizeof(g_files));
    memset(g_handles, 0, sizeof(g_handles));
    g_open_calls = 0;
    g_create_calls = 0;
    g_unlink_calls = 0;
    g_truncate_calls = 0;
    g_fail_create = 0;
    g_fail_truncate = 0;
    g_fail_create_rel = 0;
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

long long dp_msvcrt_mock_open(const char* p, long long len)
{
    ++g_open_calls;
    int idx = find_file(p, len);
    if (idx < 0)
        return -1;
    return alloc_handle(idx);
}

long long dp_msvcrt_mock_close(long long h)
{
    int slot = handle_to_slot(h);
    if (slot >= 0)
        g_handles[slot].open = 0;
    return 0;
}

long long dp_msvcrt_mock_seek(long long h, long long off, long long whence)
{
    (void)h;
    (void)off;
    if (whence == 2)
        ++g_seek_end_calls;
    return 0;
}

long long dp_msvcrt_mock_unlink(const char* p, long long len)
{
    ++g_unlink_calls;
    int idx = find_file(p, len);
    if (idx < 0)
        return (long long)0xC0000034ULL; /* STATUS_OBJECT_NAME_NOT_FOUND */
    if (g_files[idx].locked)
        return (long long)0xC0000043ULL; /* STATUS_SHARING_VIOLATION */
    g_files[idx].used = 0;
    return 0;
}

long long dp_msvcrt_mock_create(const char* p, long long len)
{
    ++g_create_calls;
    if (g_fail_create)
        return -1;
    if (g_fail_create_rel && len > 0 && p[0] != '/')
        return -1;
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

long long dp_msvcrt_mock_truncate(long long h, long long sz)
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

long long dp_msvcrt_mock_heap_alloc(long long sz)
{
    return (long long)(unsigned long long)calloc(1u, (size_t)(sz > 0 ? sz : 1));
}

void dp_msvcrt_mock_heap_free(void* p)
{
    free(p);
}

static void test_in_place_truncate_no_unlink(void)
{
    reset_vfs();
    seed_file("/disk/0/save.dat", "precious");
    g_fail_create = 1;

    void* f = dp_msvcrt_fopen("C:\\save.dat", "wb");
    W2A_EXPECT(f != (void*)0);
    W2A_EXPECT(g_truncate_calls == 1);
    W2A_EXPECT(g_unlink_calls == 0);
    W2A_EXPECT(g_create_calls == 0);
    if (f)
        dp_msvcrt_fclose(f);
    int idx = find_file("/disk/0/save.dat", 16);
    W2A_EXPECT(idx >= 0 && g_files[idx].len == 0u);

    /* If truncate fails, fopen must return NULL without unlinking or wiping data. */
    reset_vfs();
    seed_file("/disk/0/save.dat", "precious");
    g_fail_truncate = 1;
    f = dp_msvcrt_fopen("C:\\save.dat", "wb");
    W2A_EXPECT(f == (void*)0);
    W2A_EXPECT(g_unlink_calls == 0);
    W2A_EXPECT(g_create_calls == 0);
    idx = find_file("/disk/0/save.dat", 16);
    W2A_EXPECT(idx >= 0 && strcmp(g_files[idx].data, "precious") == 0);
}

static void test_relative_path_consistency(void)
{
    reset_vfs();
    seed_file("rel.txt", "local-copy");
    seed_file("/disk/0/rel.txt", "disk0-copy");

    void* f = dp_msvcrt_fopen("rel.txt", "wb");
    W2A_EXPECT(f != (void*)0);
    W2A_EXPECT(g_unlink_calls == 0);
    W2A_EXPECT(g_create_calls == 0);
    if (f)
        dp_msvcrt_fclose(f);

    int rel_i = find_file("rel.txt", 7);
    int d0_i = find_file("/disk/0/rel.txt", 15);
    W2A_EXPECT(rel_i >= 0 && g_files[rel_i].len == 0u);
    W2A_EXPECT(d0_i >= 0 && strcmp(g_files[d0_i].data, "disk0-copy") == 0);

    /* Brand-new relative file tries norm first; falls back to /disk/0/ only if norm create fails. */
    reset_vfs();
    f = dp_msvcrt_fopen("fresh.txt", "wb");
    W2A_EXPECT(f != (void*)0);
    if (f)
        dp_msvcrt_fclose(f);
    W2A_EXPECT(find_file("fresh.txt", 9) >= 0);
    W2A_EXPECT(find_file("/disk/0/fresh.txt", 17) < 0);
}

static void test_overlong_path_rejected(void)
{
    reset_vfs();
    char long_path[300];
    long_path[0] = 'C';
    long_path[1] = ':';
    long_path[2] = '\\';
    for (int i = 3; i < 290; ++i)
        long_path[i] = 'a';
    long_path[290] = '\0';

    void* f = dp_msvcrt_fopen(long_path, "wb");
    W2A_EXPECT(f == (void*)0);
    W2A_EXPECT(g_open_calls == 0 && g_create_calls == 0 && g_unlink_calls == 0);
}

static void test_remove_relative_and_errors(void)
{
    /* 1. Relative file exists: deletes relative file, preserves /disk/0/ copy. */
    reset_vfs();
    seed_file("rm.txt", "local");
    seed_file("/disk/0/rm.txt", "disk0");
    W2A_EXPECT(dp_msvcrt_remove("rm.txt") == 0);
    W2A_EXPECT(find_file("rm.txt", 6) < 0);
    W2A_EXPECT(find_file("/disk/0/rm.txt", 14) >= 0);

    /* 2. Relative file locked (STATUS_SHARING_VIOLATION): must fail and NOT delete /disk/0/ copy! */
    reset_vfs();
    seed_file("locked.txt", "held");
    g_files[find_file("locked.txt", 10)].locked = 1;
    seed_file("/disk/0/locked.txt", "precious-disk0");
    W2A_EXPECT(dp_msvcrt_remove("locked.txt") == -1);
    W2A_EXPECT(g_unlink_calls == 1);
    W2A_EXPECT(find_file("locked.txt", 10) >= 0);
    W2A_EXPECT(find_file("/disk/0/locked.txt", 18) >= 0);

    /* 3. Relative file missing (STATUS_OBJECT_NAME_NOT_FOUND): falls back to /disk/0/ copy. */
    reset_vfs();
    seed_file("/disk/0/onlydisk.txt", "disk0");
    W2A_EXPECT(dp_msvcrt_remove("onlydisk.txt") == 0);
    W2A_EXPECT(g_unlink_calls == 2);
    W2A_EXPECT(find_file("/disk/0/onlydisk.txt", 20) < 0);

    /* 4. Over-long path: fails closed with 0 syscalls. */
    reset_vfs();
    char long_path[300];
    long_path[0] = 'C';
    long_path[1] = ':';
    long_path[2] = '\\';
    for (int i = 3; i < 290; ++i)
        long_path[i] = 'r';
    long_path[290] = '\0';
    W2A_EXPECT(dp_msvcrt_remove(long_path) == -1);
    W2A_EXPECT(g_unlink_calls == 0);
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
    W2A_EXPECT(dp_msvcrt_wopen(kNoByte, 0x0302 /* _O_CREAT | _O_TRUNC | _O_RDWR */) == -1);
    W2A_EXPECT(g_files[other].len == 8u);
    W2A_EXPECT(g_open_calls == 0 && g_create_calls == 0);

    /* The buffer's worth of units names another file, the whole name does not. */
    unsigned short longer[256 + 1];
    char cut[256];
    const int skip = 256 - 256;
    for (int i = 0; i < 256; ++i)
        longer[i] = i < skip ? ((i & 1) ? '\\' : '.') : 'a';
    longer[256] = 0;
    memset(cut, 'a', sizeof(cut) - 1);
    cut[255] = '\0';
    seed_file(cut, "precious");
    const int cut_file = find_file(cut, 255);
    W2A_EXPECT(dp_msvcrt_wopen(longer, 0x0302) == -1);
    W2A_EXPECT(cut_file >= 0 && g_files[cut_file].len == 8u);

    W2A_EXPECT(dp_msvcrt_wopen(kPlain, 0) >= 0);
}

/* _wfopen names the same file as _wopen: U+00E4 is the byte 0xE4, not UTF-8,
 * and a name with no byte form is refused. */
static void test_wfopen_uses_the_name_of_wopen(void)
{
    static const unsigned short kLatin1[] = {'C', ':', '\\', 0x00E4, '.', 't', 'x', 't', 0};
    static const unsigned short kNoByte[] = {'C', ':', '\\', 0x0142, '.', 't', 'x', 't', 0};
    static const unsigned short kRead[] = {'r', 0};
    static const unsigned short kWrite[] = {'w', 0};
    reset_vfs();
    seed_file("/disk/0/\xE4.txt", "precious");
    W2A_EXPECT(dp_msvcrt_wopen(kLatin1, 0) >= 0);
    void* f = dp_msvcrt_wfopen(kLatin1, kRead);
    W2A_EXPECT(f != (void*)0);
    if (f)
        W2A_EXPECT(dp_msvcrt_fclose(f) == 0);

    g_open_calls = 0;
    g_create_calls = 0;
    W2A_EXPECT(dp_msvcrt_wfopen(kNoByte, kWrite) == (void*)0 && dp_msvcrt_errno() == 2 /* ENOENT */);
    W2A_EXPECT(g_open_calls == 0 && g_create_calls == 0);
}

/* _O_EXCL refuses an existing file; _O_TRUNC and _O_APPEND count without
 * _O_CREAT, and _O_TRUNC only with write access. */
static void test_open_flags(void)
{
    reset_vfs();
    seed_file("/disk/0/f.txt", "precious");
    const int f = find_file("/disk/0/f.txt", 13);
    W2A_EXPECT(dp_msvcrt_open("C:\\f.txt", 0x0702 /* CREAT | TRUNC | EXCL | RDWR */) == -1);
    W2A_EXPECT(g_files[f].len == 8u && g_handles[0].open == 0);
    W2A_EXPECT(dp_msvcrt_open("C:\\fresh.txt", 0x0502 /* CREAT | EXCL | RDWR */) >= 0);
    W2A_EXPECT(dp_msvcrt_open("C:\\f.txt", 0x0200 /* TRUNC | RDONLY */) >= 0);
    W2A_EXPECT(g_files[f].len == 8u);
    g_seek_end_calls = 0;
    W2A_EXPECT(dp_msvcrt_open("C:\\f.txt", 0x000A /* APPEND | RDWR */) >= 0);
    W2A_EXPECT(g_seek_end_calls == 1);
    W2A_EXPECT(dp_msvcrt_open("C:\\f.txt", 0x0202 /* TRUNC | RDWR */) >= 0);
    W2A_EXPECT(g_files[f].len == 0u);
}

/* SYS_WRITE takes at most 4096 bytes a call. */
static void test_console_write_is_chunked(void)
{
    static char text[10001];
    memset(text, 'x', sizeof(text) - 1);
    W2A_EXPECT(dp_int80_trap_install() == 0);
    W2A_EXPECT(dp_msvcrt_write(1, text, 10000) == 10000);
    W2A_EXPECT(g_int80_write_bytes == 10000);
    g_int80_write_bytes = 0;
    W2A_EXPECT(dp_msvcrt_fwrite_stdout(text, 10000) == 10000);
    W2A_EXPECT(g_int80_write_bytes == 10000);
    g_int80_write_bytes = 0;
    W2A_EXPECT(dp_msvcrt_puts(text) >= 0);
    W2A_EXPECT(g_int80_write_bytes == 10001);
    g_int80_write_bytes = 0;
    W2A_EXPECT(dp_msvcrt_cputs(text) == 0);
    W2A_EXPECT(g_int80_write_bytes == 10000);
}

static void test_string_precision(void)
{
    crtp_narrow_cases(dp_msvcrt_format, CRTP_STAR | CRTP_NUL_TEXT);
    crtp_wide_cases(dp_msvcrt_wformat, CRTP_STAR | CRTP_NUL_TEXT);

    /* The precision counts UTF-16 units; a pair is never read beyond it. */
    static const unsigned short fmt[] = {'%', '.', '*', 's', 0};
    static const unsigned short face[] = {0xD83D, 0xDE00, 0xD83D, 0xDE00, 0};
    unsigned short out[16];
    W2A_EXPECT(dp_msvcrt_wformat(out, 16, fmt, 4, face) == 4 && memcmp(out, face, sizeof(face)) == 0);
    W2A_EXPECT(dp_msvcrt_wformat(out, 16, fmt, 2, face) == 2 && memcmp(out, face, 4) == 0 && out[2] == 0);
    W2A_EXPECT(dp_msvcrt_wformat(out, 16, fmt, 1, face) == 1 && out[0] == 0xFFFD && out[1] == 0);
}

int main(void)
{
    setvbuf(stdout, (char*)0, _IONBF, 0);
    test_in_place_truncate_no_unlink();
    test_relative_path_consistency();
    test_overlong_path_rejected();
    test_remove_relative_and_errors();
    test_wide_names_are_not_substituted();
    test_wfopen_uses_the_name_of_wopen();
    test_open_flags();
    test_console_write_is_chunked();
    test_string_precision();
    return w2a_finish("dp_win32_msvcrt");
}
