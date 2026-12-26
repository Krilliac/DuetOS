/* DP-04: PE32 msvcrt.dll path syscalls, 32-bit seeks and 64-bit printf
 * arguments, run against a fake kernel that applies the real argument
 * rules. */
#include "dp_win32_crt32_kernel.h"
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

extern int dp_m32_format(char* out, int cap, const char* fmt, ...);
extern int dp_m32_wformat(unsigned short* out, int cap, const unsigned short* fmt, ...);
extern int (*dp_m32_sprintf_export)(char*, const char*, ...);

#include <stdint.h>

extern int dp_m32_open(const char* path, int oflag);
extern int dp_m32_errno(void);
extern int dp_m32_close(int fd);
extern int dp_m32_read(int fd, void* buf, unsigned cnt);
extern int dp_m32_write(int fd, const void* buf, unsigned cnt);
extern long long dp_m32_lseek(int fd, long long off, int origin);
extern long long dp_m32_lseeki64(int fd, long long off, int origin);
extern int dp_m32_stat(const char* path, void* st);
extern int dp_m32_fstati64(int fd, void* st);
extern int dp_m32_access(const char* path, int mode);
extern int dp_m32_sprintf(char* buf, const char* fmt, ...);

int dp_m32_syscall(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                   unsigned long long a4)
{
    return fk_syscall(nr, a1, a2, a3, a4);
}

static void test_paths_and_seek(void)
{
    fk_reset();
    (void)fk_add("/disk/0/a.txt", "0123456789", 0);
    (void)fk_add("/disk/0/ro.txt", "x", 1);

    unsigned char st[56];
    uint32_t size32 = 0;
    uint16_t mode = 0;
    memset(st, 0xAA, sizeof(st));
    W2A_EXPECT(dp_m32_stat("C:\\a.txt", st) == 0);
    memcpy(&mode, st + 6, 2);
    memcpy(&size32, st + 20, 4);
    W2A_EXPECT(mode == 0x81B6u && size32 == 10);
    /* A relative name falls back to /disk/0. */
    W2A_EXPECT(dp_m32_stat("a.txt", st) == 0);
    W2A_EXPECT(dp_m32_stat("C:\\missing", st) == -1);

    W2A_EXPECT(dp_m32_access("C:\\a.txt", 0) == 0);
    W2A_EXPECT(dp_m32_access("a.txt", 2) == 0);
    W2A_EXPECT(dp_m32_access("C:\\ro.txt", 4) == 0);
    W2A_EXPECT(dp_m32_access("C:\\ro.txt", 2) == -1);
    W2A_EXPECT(dp_m32_access("C:\\missing", 0) == -1);

    int fd = dp_m32_open("C:\\a.txt", 0);
    W2A_EXPECT(fd >= 3);
    char buf[16] = {0};
    W2A_EXPECT(dp_m32_lseek(fd, -4, 2) == 6);
    W2A_EXPECT(dp_m32_read(fd, buf, 8) == 4 && memcmp(buf, "6789", 4) == 0);
    W2A_EXPECT(dp_m32_lseeki64(fd, -3, 2) == 7);
    W2A_EXPECT(dp_m32_lseeki64(fd, 0x100000001LL, 0) == 0x100000001LL);
    W2A_EXPECT(dp_m32_lseeki64(fd, -1, 1) == 0x100000000LL);

    /* msvcrt's _fstati64 fills the 48-byte struct _stat32i64. */
    memset(st, 0xAA, sizeof(st));
    W2A_EXPECT(dp_m32_fstati64(fd, st) == 0);
    int64_t size64 = 0;
    memcpy(&size64, st + 24, 8);
    W2A_EXPECT(size64 == 10);
    for (int i = 48; i < 56; ++i)
        W2A_EXPECT(st[i] == 0xAA);
    W2A_EXPECT(dp_m32_close(fd) == 0);
}

static void test_printf_width_of_arguments(void)
{
    char buf[128];
    (void)dp_m32_sprintf(buf, "%lld %d", 5000000000LL, 7);
    W2A_EXPECT(strcmp(buf, "5000000000 7") == 0);
    (void)dp_m32_sprintf(buf, "%I64d %d", -5000000000LL, 8);
    W2A_EXPECT(strcmp(buf, "-5000000000 8") == 0);
    (void)dp_m32_sprintf(buf, "%I64x %llu %u", 0x123456789ABLL, 18000000000000000000ULL, 9u);
    W2A_EXPECT(strcmp(buf, "123456789ab 18000000000000000000 9") == 0);
    (void)dp_m32_sprintf(buf, "[%*d][%-*d]", 4, 5, 3, 6);
    W2A_EXPECT(strcmp(buf, "[   5][6  ]") == 0);
    (void)dp_m32_sprintf(buf, "%I32d %ld %hu", 1, 2L, 3);
    W2A_EXPECT(strcmp(buf, "1 2 3") == 0);
}

/* One syscall moves at most 4096 bytes; _read and _write have to ask again. */
static void test_transfers_larger_than_one_syscall(void)
{
    static unsigned char out[10000];
    static unsigned char in[12000];
    for (unsigned i = 0; i < sizeof(out); ++i)
        out[i] = (unsigned char)(i % 251u);
    fk_reset();
    (void)fk_add("/disk/0/big.bin", "", 0);
    int fd = dp_m32_open("C:\\big.bin", 2 /* _O_RDWR */);
    W2A_EXPECT(fd >= 3);
    W2A_EXPECT(dp_m32_write(fd, out, sizeof(out)) == (int)sizeof(out));
    W2A_EXPECT(dp_m32_lseeki64(fd, 0, 0) == 0);
    W2A_EXPECT(dp_m32_read(fd, in, sizeof(in)) == (int)sizeof(out));
    W2A_EXPECT(memcmp(in, out, sizeof(out)) == 0);
    W2A_EXPECT(dp_m32_read(fd, in, sizeof(in)) == 0);
    W2A_EXPECT(dp_m32_close(fd) == 0);
    W2A_EXPECT(dp_m32_write(1, out, sizeof(out)) == (int)sizeof(out));
    W2A_EXPECT(g_fk_stdout_bytes == sizeof(out));
}

/* A pipe gives what it holds. Asking again when it holds nothing would wait for
 * the writer, also after a whole number of 4096-byte chunks. */
static void test_read_does_not_wait_after_whole_chunks(void)
{
    static unsigned char in[12000];
    static const struct
    {
        int size;
        int stream;
        unsigned want;
        int got;
    } kCases[] = {
        {4096, 1, sizeof(in), 4096}, /* one full chunk */
        {8192, 1, sizeof(in), 8192}, /* the writer filled it again */
        {5000, 1, sizeof(in), 5000}, /* a short chunk ends it, as before */
        {8192, 1, 8192u, 8192},      /* all that was asked for */
        {4096, 0, sizeof(in), 4096}, /* a file of the same size: end of file */
        {12288, 0, sizeof(in), 12000},
    };
    for (unsigned i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        fk_reset();
        const int f = fk_add("/disk/0/pipe", "", 0);
        memset(g_fk_files[f].data, 'p', (size_t)kCases[i].size);
        g_fk_files[f].size = kCases[i].size;
        g_fk_files[f].stream = kCases[i].stream;
        const int fd = dp_m32_open("C:\\pipe", 0);
        W2A_EXPECT(fd >= 3);
        W2A_EXPECT(dp_m32_read(fd, in, kCases[i].want) == kCases[i].got);
        W2A_EXPECT(g_fk_waits == 0);
        W2A_EXPECT(kCases[i].stream || g_fk_state_queries <= 1); /* a file is asked for once */
        W2A_EXPECT(dp_m32_close(fd) == 0);
    }
}

/* _O_TRUNC, _O_EXCL and _O_APPEND, for drive-qualified and relative names. */
static void test_open_flags(void)
{
    static const char* const kNames[] = {"C:\\f.txt", "f.txt"};
    for (int i = 0; i < 2; ++i)
    {
        fk_reset();
        const int f = fk_add("/disk/0/f.txt", "0123456789", 0);
        W2A_EXPECT(dp_m32_open(kNames[i], 0x0702 /* CREAT | TRUNC | EXCL | RDWR */) == -1);
        W2A_EXPECT(dp_m32_errno() == 17 /* EEXIST */);
        W2A_EXPECT(g_fk_files[f].size == 10 && g_fk_handles[0].file < 0);

        /* _O_TRUNC needs write access. */
        int fd = dp_m32_open(kNames[i], 0x0200);
        W2A_EXPECT(fd >= 3 && dp_m32_close(fd) == 0);
        W2A_EXPECT(g_fk_files[f].size == 10);

        fd = dp_m32_open(kNames[i], 0x0009 /* APPEND | WRONLY */);
        W2A_EXPECT(fd >= 3 && dp_m32_write(fd, "ab", 2) == 2 && dp_m32_close(fd) == 0);
        W2A_EXPECT(g_fk_files[f].size == 12 && memcmp(g_fk_files[f].data, "0123456789ab", 12) == 0);

        fd = dp_m32_open(kNames[i], 0x0301 /* CREAT | TRUNC | WRONLY */);
        W2A_EXPECT(fd >= 3 && dp_m32_write(fd, "new", 3) == 3 && dp_m32_close(fd) == 0);
        W2A_EXPECT(g_fk_files[f].size == 3);
    }
    int fd = dp_m32_open("C:\\fresh.txt", 0x0502 /* CREAT | EXCL | RDWR */);
    W2A_EXPECT(fd >= 3 && dp_m32_close(fd) == 0);
}

static void test_string_precision(void)
{
    crtp_narrow_cases(dp_m32_format, CRTP_STAR | CRTP_NUL_TEXT);
    crtp_wide_cases(dp_m32_wformat, CRTP_STAR | CRTP_NUL_TEXT);

    /* sprintf into a buffer that is just large enough, next to a neighbour. */
    char* name = (char*)malloc(8);
    char* dst = (char*)malloc(9);
    memcpy(name, ".textbss", 8);
    W2A_EXPECT(dp_m32_sprintf_export(dst, "%.*s", 8, name) == 8 && strcmp(dst, ".textbss") == 0);
    W2A_EXPECT(dp_m32_sprintf_export(dst, "%.8s", name) == 8 && strcmp(dst, ".textbss") == 0);
    free(dst);
    free(name);
}

/* Every name means the file kernel32 takes it for. */
extern char* dp_m32_directory_slot(void);
static void name_open(const char* name)
{
    (void)dp_m32_open(name, 0);
}
static void name_create(const char* name)
{
    (void)dp_m32_close(dp_m32_open(name, 0x0102));
}
static void name_stat(const char* name)
{
    unsigned char st[36];
    (void)dp_m32_stat(name, st);
}
static void name_access(const char* name)
{
    (void)dp_m32_access(name, 0);
}
static void test_names(void)
{
    static const RuntimeCall kCalls[] = {{"open", name_open, 0, 0, 0},
                                         {"create", name_create, 0, 0, 0},
                                         {"stat", name_stat, 1, 0, 0},
                                         {"access", name_access, 1, 0, 0}};
    check_runtime_names(kCalls, (int)(sizeof(kCalls) / sizeof(kCalls[0])), dp_m32_directory_slot(), fk_reset);
}

int main(void)
{
    test_paths_and_seek();
    test_transfers_larger_than_one_syscall();
    test_read_does_not_wait_after_whole_chunks();
    test_open_flags();
    test_printf_width_of_arguments();
    test_string_precision();
    test_names();
    return w2a_finish("dp_win32_msvcrt_32");
}
