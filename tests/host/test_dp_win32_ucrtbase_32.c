/* Deep Pass FIX-dp-win32-libs (gm:s63:02):
 * PE32 ucrtbase_32!_lseeki64, _fseeki64, _ftelli64 must preserve full 64-bit
 * file offsets (> 4 GiB) via SYS_WIN32_EXT_OP op 1 (FileSeek64), and _chsize_s
 * must reject sizes > 0xFFFFFFFFLL instead of truncating to 32 bits (which
 * turned a 4 GiB resize into a 0-byte wipe!). */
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

extern int dp_u32_format(char* out, int cap, const char* fmt, ...);
extern int dp_u32_wformat(unsigned short* out, int cap, const unsigned short* fmt, ...);

#include <stdint.h>

extern int dp_u32_install_fd(int fd, unsigned int handle);
extern void* dp_u32_install_file(int idx, int fd);
extern long long dp_u32_lseeki64(int fd, long long off, int origin);
extern int dp_u32_fseeki64(void* f, long long off, int whence);
extern long long dp_u32_ftelli64(void* f);
extern int dp_u32_chsize_s(int fd, long long size);
extern int dp_u32_open(const char* path, int oflag);
extern int dp_u32_close(int fd);
extern int dp_u32_read(int fd, void* buf, unsigned cnt);
extern int dp_u32_write(int fd, const void* buf, unsigned cnt);
extern long long dp_u32_lseek(int fd, long long off, int origin);
extern int dp_u32_remove(const char* path);
extern int dp_u32_rename(const char* from, const char* to);
extern int dp_u32_stat64(const char* path, void* st);
extern int dp_u32_stat64i32(const char* path, void* st);
extern int dp_u32_fstat64(int fd, void* st);
extern int dp_u32_fstat64i32(int fd, void* st);
extern void* dp_u32_fopen(const char* path, const char* mode);
extern int dp_u32_fclose(void* f);
extern unsigned dp_u32_fwrite(const void* p, unsigned n, void* f);
extern unsigned dp_u32_fread(void* p, unsigned n, void* f);
extern int dp_u32_errno(void);
extern void* dp_u32_wfopen(const unsigned short* path, const unsigned short* mode);
extern int dp_u32_wopen(const unsigned short* path, int oflag);
extern int dp_u32_wstat64(const unsigned short* path, void* st);
extern int dp_u32_wstat64i32(const unsigned short* path, void* st);
extern int dp_u32_snprintf_s(char* buf, unsigned cap, unsigned maxc, const char* fmt, ...);
extern int dp_u32_sprintf_s(char* buf, unsigned cap, const char* fmt, ...);
extern int dp_u32_swprintf(unsigned short* buf, unsigned cap, const unsigned short* fmt, ...);
extern int dp_u32_snwprintf_s(unsigned short* buf, unsigned cap, unsigned maxc, const unsigned short* fmt, ...);

static int g_use_fs = 0;
extern unsigned long dp_u32_strftime(char* dst, unsigned long cap, const char* fmt, const int* tm);

static int64_t g_pos = 0;
static int64_t g_size = 0x200000000LL; /* 8 GiB virtual file */
static int g_seek64_calls = 0;
static int g_truncate_calls = 0;
static uint32_t g_last_truncate_sz = 0;

int dp_u32_syscall(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                   unsigned long long a4)
{
    if (g_use_fs)
        return fk_syscall(nr, a1, a2, a3, a4);
    if (nr == 23u /* SYS_FILE_SEEK (32-bit) */)
    {
        int32_t off = (int32_t)(uint32_t)a2;
        uint32_t whence = (uint32_t)a3;
        int64_t next = (whence == 0u) ? (int64_t)off : (whence == 1u ? g_pos + off : g_size + off);
        if (next < 0)
            return -1;
        g_pos = next;
        return (int)(uint32_t)(g_pos & 0xFFFFFFFFULL);
    }
    if (nr == 240u /* SYS_WIN32_EXT_OP */ && a1 == 1ULL /* FileSeek64 */)
    {
        (void)a2;
        ++g_seek64_calls;
        int64_t io = 0;
        memcpy(&io, (const void*)a3, sizeof(io));
        uint32_t whence = (uint32_t)a4;
        int64_t next = (whence == 0u) ? io : (whence == 1u ? g_pos + io : g_size + io);
        if (next < 0)
            return -1;
        g_pos = next;
        memcpy((void*)a3, &g_pos, sizeof(g_pos));
        return 0;
    }
    if (nr == 232u /* SYS_FILE_TRUNCATE */)
    {
        ++g_truncate_calls;
        g_last_truncate_sz = (uint32_t)a2;
        g_size = (int64_t)g_last_truncate_sz;
        return 0;
    }
    return 0;
}

static void test_64bit_seek_and_chsize_guard(void)
{
    g_pos = 0;
    g_size = 0x200000000LL;
    g_seek64_calls = 0;
    g_truncate_calls = 0;

    int fd = dp_u32_install_fd(3, 0x1100u);
    void* fp = dp_u32_install_file(3, fd);
    W2A_EXPECT(fd == 3 && fp != (void*)0);

    const long long target1 = 0x100000100LL; /* > 4 GiB */
    W2A_EXPECT(dp_u32_lseeki64(fd, target1, 0) == target1);
    W2A_EXPECT(g_pos == target1);
    W2A_EXPECT(g_seek64_calls >= 1);

    const long long target2 = 0x180000200LL;
    W2A_EXPECT(dp_u32_fseeki64(fp, target2, 0) == 0);
    W2A_EXPECT(dp_u32_ftelli64(fp) == target2);

    /* _chsize_s with 4 GiB (wraps to 0 in 32 bits) MUST fail without calling SYS_FILE_TRUNCATE! */
    W2A_EXPECT(dp_u32_chsize_s(fd, 0x100000000LL) != 0);
    W2A_EXPECT(g_truncate_calls == 0);
    W2A_EXPECT(g_size == 0x200000000LL);

    /* Valid 32-bit size still succeeds. */
    W2A_EXPECT(dp_u32_chsize_s(fd, 4096LL) == 0);
    W2A_EXPECT(g_truncate_calls == 1 && g_last_truncate_sz == 4096u);
}

static void test_open_stat_rename_remove(void)
{
    fk_reset();
    g_use_fs = 1;
    (void)fk_add("/disk/0/a.txt", "0123456789", 0);
    (void)fk_add("/disk/0/ro.txt", "x", 1);

    /* A Windows path opens; before the fix the path length was 0. */
    int fd = dp_u32_open("C:\\a.txt", 0);
    W2A_EXPECT(fd >= 3);
    char buf[16] = {0};
    W2A_EXPECT(dp_u32_read(fd, buf, 4) == 4 && memcmp(buf, "0123", 4) == 0);

    /* 32-bit _lseek with a negative offset moves backwards. */
    W2A_EXPECT(dp_u32_lseek(fd, -4, 2) == 6);
    W2A_EXPECT(dp_u32_read(fd, buf, 8) == 4 && memcmp(buf, "6789", 4) == 0);
    W2A_EXPECT(dp_u32_lseek(fd, -2, 1) == 8);
    W2A_EXPECT(dp_u32_lseek(fd, -20, 0) == -1);
    W2A_EXPECT(dp_u32_close(fd) == 0);

    fd = dp_u32_open("C:\\new.bin", 0x0102 /* _O_CREAT | _O_RDWR */);
    W2A_EXPECT(fd >= 3);
    W2A_EXPECT(dp_u32_write(fd, "hello", 5) == 5);
    W2A_EXPECT(dp_u32_close(fd) == 0);
    W2A_EXPECT(dp_u32_open("C:\\new.bin", 0x0502 /* _O_CREAT | _O_EXCL | _O_RDWR */) == -1);
    W2A_EXPECT(dp_u32_errno() == 17 /* EEXIST */);

    unsigned char st[56];
    int64_t size64 = 0;
    int32_t size32 = 0;
    uint16_t mode = 0;
    memset(st, 0xAA, sizeof(st));
    W2A_EXPECT(dp_u32_stat64("C:\\new.bin", st) == 0);
    memcpy(&mode, st + 6, 2);
    memcpy(&size64, st + 24, 8);
    W2A_EXPECT(mode == 0x81B6u && size64 == 5);
    W2A_EXPECT(dp_u32_stat64("C:\\ro.txt", st) == 0);
    memcpy(&mode, st + 6, 2);
    W2A_EXPECT(mode == 0x8124u);
    W2A_EXPECT(dp_u32_stat64("C:\\missing", st) == -1 && dp_u32_errno() == 2);

    /* struct _stat64i32 is 48 bytes with a 32-bit st_size at offset 20. */
    memset(st, 0xAA, sizeof(st));
    W2A_EXPECT(dp_u32_stat64i32("C:\\new.bin", st) == 0);
    memcpy(&size32, st + 20, 4);
    W2A_EXPECT(size32 == 5);
    for (int i = 48; i < 56; ++i)
        W2A_EXPECT(st[i] == 0xAA);

    fd = dp_u32_open("C:\\new.bin", 0);
    memset(st, 0xAA, sizeof(st));
    W2A_EXPECT(dp_u32_fstat64(fd, st) == 0);
    memcpy(&size64, st + 24, 8);
    W2A_EXPECT(size64 == 5);
    memset(st, 0xAA, sizeof(st));
    W2A_EXPECT(dp_u32_fstat64i32(fd, st) == 0);
    memcpy(&size32, st + 20, 4);
    W2A_EXPECT(size32 == 5);
    for (int i = 48; i < 56; ++i)
        W2A_EXPECT(st[i] == 0xAA);
    W2A_EXPECT(dp_u32_close(fd) == 0);

    W2A_EXPECT(dp_u32_rename("C:\\new.bin", "C:\\moved.bin") == 0);
    W2A_EXPECT(fk_find("/disk/0/moved.bin") >= 0 && fk_find("/disk/0/new.bin") < 0);
    W2A_EXPECT(dp_u32_rename("C:\\moved.bin", "C:\\a.txt") == -1 && dp_u32_errno() == 13);
    W2A_EXPECT(dp_u32_remove("C:\\moved.bin") == 0);
    W2A_EXPECT(fk_find("/disk/0/moved.bin") < 0);
    W2A_EXPECT(dp_u32_remove("C:\\moved.bin") == -1 && dp_u32_errno() == 2);

    /* fopen("w") truncates and fopen("a") appends, now that open works. */
    void* f = dp_u32_fopen("C:\\a.txt", "w");
    W2A_EXPECT(f != (void*)0);
    W2A_EXPECT(dp_u32_fwrite("ab", 2, f) == 2);
    W2A_EXPECT(dp_u32_fclose(f) == 0);
    f = dp_u32_fopen("C:\\a.txt", "a");
    W2A_EXPECT(f != (void*)0);
    W2A_EXPECT(dp_u32_fwrite("cd", 2, f) == 2);
    W2A_EXPECT(dp_u32_fclose(f) == 0);
    const int a = fk_find("/disk/0/a.txt");
    W2A_EXPECT(a >= 0 && g_fk_files[a].size == 4 && memcmp(g_fk_files[a].data, "abcd", 4) == 0);
    g_use_fs = 0;
}

/* D: is /disk/1, as in kernel32 and msvcrt: a write or delete on D: must
 * leave the file of the same name on C: alone. */
static void test_drive_letters_pick_the_volume(void)
{
    fk_reset();
    g_use_fs = 1;
    const int c_a = fk_add("/disk/0/a.txt", "ccc", 0);
    const int d_a = fk_add("/disk/1/a.txt", "dddddd", 0);
    void* f = dp_u32_fopen("D:\\a.txt", "w");
    W2A_EXPECT(f != (void*)0);
    W2A_EXPECT(f == (void*)0 || dp_u32_fclose(f) == 0);
    W2A_EXPECT(g_fk_files[c_a].size == 3 && g_fk_files[d_a].size == 0);

    (void)fk_add("/disk/0/b.txt", "c", 0);
    (void)fk_add("/disk/1/b.txt", "d", 0);
    W2A_EXPECT(dp_u32_remove("d:\\b.txt") == 0);
    W2A_EXPECT(fk_find("/disk/0/b.txt") >= 0 && fk_find("/disk/1/b.txt") < 0);

    (void)fk_add("/disk/0/e.txt", "c", 0);
    (void)fk_add("/disk/1/e.txt", "d", 0);
    W2A_EXPECT(dp_u32_rename("D:\\e.txt", "D:\\f.txt") == 0);
    W2A_EXPECT(fk_find("/disk/0/e.txt") >= 0 && fk_find("/disk/1/f.txt") >= 0);
    W2A_EXPECT(fk_find("/disk/0/f.txt") < 0);

    (void)fk_add("/disk/0/s.txt", "c", 0);
    (void)fk_add("/disk/1/s.txt", "dddd", 0);
    unsigned char st[56];
    int64_t size64 = 0;
    W2A_EXPECT(dp_u32_stat64("D:\\s.txt", st) == 0);
    memcpy(&size64, st + 24, 8);
    W2A_EXPECT(size64 == 4);
    g_use_fs = 0;
}

/* Every spelling of a name on the current drive is one file. */
static void test_relative_and_volume_paths(void)
{
    fk_reset();
    g_use_fs = 1;
    (void)fk_add("/disk/0/rel.txt", "relative", 0);
    static const char* const kSpellings[] = {"rel.txt", ".\\rel.txt", "\\rel.txt", "/rel.txt"};
    for (int i = 0; i < 4; ++i)
    {
        const int fd = dp_u32_open(kSpellings[i], 0);
        W2A_EXPECT(fd >= 3);
        if (fd >= 3)
            W2A_EXPECT(dp_u32_close(fd) == 0);
    }
    unsigned char st[56];
    W2A_EXPECT(dp_u32_stat64("rel.txt", st) == 0);
    W2A_EXPECT(dp_u32_open("missing.txt", 0) == -1 && dp_u32_errno() == 2);
    W2A_EXPECT(dp_u32_remove("missing.txt") == -1 && dp_u32_errno() == 2);

    void* f = dp_u32_fopen("new.ini", "w");
    W2A_EXPECT(f != (void*)0);
    W2A_EXPECT(f == (void*)0 || dp_u32_fclose(f) == 0);
    W2A_EXPECT(fk_find("/disk/0/new.ini") >= 0);
    W2A_EXPECT(dp_u32_rename("new.ini", "old.ini") == 0);
    W2A_EXPECT(fk_find("/disk/0/old.ini") >= 0);
    W2A_EXPECT(dp_u32_rename("old.ini", "rel.txt") == -1 && dp_u32_errno() == 13);
    W2A_EXPECT(dp_u32_rename("old.ini", "C:\\moved.ini") == 0);
    W2A_EXPECT(fk_find("/disk/0/moved.ini") >= 0);
    W2A_EXPECT(dp_u32_remove("moved.ini") == 0);
    W2A_EXPECT(fk_find("/disk/0/moved.ini") < 0);
    g_use_fs = 0;
}

/* One syscall moves at most 4096 bytes; the CRT has to ask again. */
static void test_transfers_larger_than_one_syscall(void)
{
    static unsigned char out[10000];
    static unsigned char in[12000];
    for (unsigned i = 0; i < sizeof(out); ++i)
        out[i] = (unsigned char)(i % 251u);
    fk_reset();
    g_use_fs = 1;
    void* f = dp_u32_fopen("C:\\big.bin", "w");
    W2A_EXPECT(f != (void*)0);
    W2A_EXPECT(dp_u32_fwrite(out, sizeof(out), f) == sizeof(out));
    W2A_EXPECT(dp_u32_fclose(f) == 0);
    const int big = fk_find("/disk/0/big.bin");
    W2A_EXPECT(big >= 0 && g_fk_files[big].size == (int64_t)sizeof(out));

    f = dp_u32_fopen("C:\\big.bin", "r");
    W2A_EXPECT(f != (void*)0);
    W2A_EXPECT(dp_u32_fread(in, sizeof(in), f) == sizeof(out));
    W2A_EXPECT(memcmp(in, out, sizeof(out)) == 0);
    W2A_EXPECT(dp_u32_fclose(f) == 0);

    W2A_EXPECT(dp_u32_write(1, out, sizeof(out)) == (int)sizeof(out));
    W2A_EXPECT(g_fk_stdout_bytes == sizeof(out));
    g_use_fs = 0;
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
        g_use_fs = 1;
        const int f = fk_add("/disk/0/pipe", "", 0);
        memset(g_fk_files[f].data, 'p', (size_t)kCases[i].size);
        g_fk_files[f].size = kCases[i].size;
        g_fk_files[f].stream = kCases[i].stream;
        const int fd = dp_u32_open("C:\\pipe", 0);
        W2A_EXPECT(fd >= 3);
        W2A_EXPECT(dp_u32_read(fd, in, kCases[i].want) == kCases[i].got);
        W2A_EXPECT(g_fk_waits == 0);
        W2A_EXPECT(kCases[i].stream || g_fk_state_queries <= 1); /* a file is asked for once */
        W2A_EXPECT(dp_u32_close(fd) == 0);
    }
    g_use_fs = 0;
}

/* A wide name that has no byte form, or does not fit, names no file: it must
 * never be opened under a substituted or a cut name. */
static void test_wide_names_are_not_substituted(void)
{
    static const unsigned short kWrite[] = {'w', 0};
    static const unsigned short kPlain[] = {'C', ':', '\\', 'a', '.', 't', 'x', 't', 0};
    static const unsigned short kLatin1[] = {'C', ':', '\\', 0x00F6, '.', 't', 'x', 't', 0};
    static const unsigned short kNoByte[] = {'C', ':', '\\', 0x0142, '.', 't', 'x', 't', 0};
    unsigned char st[56];
    fk_reset();
    g_use_fs = 1;
    (void)fk_add("/disk/0/a.txt", "abc", 0);
    const int other = fk_add("/disk/0/?.txt", "precious", 0);

    W2A_EXPECT(dp_u32_wfopen(kNoByte, kWrite) == (void*)0 && dp_u32_errno() == 2);
    W2A_EXPECT(dp_u32_wopen(kNoByte, 0x0302 /* _O_CREAT | _O_TRUNC | _O_RDWR */) == -1);
    W2A_EXPECT(dp_u32_wstat64(kNoByte, st) == -1);
    W2A_EXPECT(dp_u32_wstat64i32(kNoByte, st) == -1);
    W2A_EXPECT(g_fk_files[other].size == 8);

    /* U+0080..U+00FF pass as their byte, as in kernel32; never as '?'. */
    W2A_EXPECT(dp_u32_wstat64(kLatin1, st) == -1);
    void* f = dp_u32_wfopen(kLatin1, kWrite);
    W2A_EXPECT(f == (void*)0 || dp_u32_fclose(f) == 0);
    W2A_EXPECT(g_fk_files[other].size == 8);
    W2A_EXPECT(fk_find("/disk/0/\xF6.txt") >= 0);

    /* 256 units: the first 255 name another file. */
    char cut[256];
    unsigned short longer[257];
    memset(cut, 'a', sizeof(cut) - 1);
    memcpy(cut, "/disk/0/", 8);
    cut[255] = '\0';
    for (int i = 0; i < 255; ++i)
        longer[i] = (unsigned char)cut[i];
    longer[255] = 'b';
    longer[256] = 0;
    const int cut_file = fk_add(cut, "precious", 0);
    W2A_EXPECT(dp_u32_wfopen(longer, kWrite) == (void*)0);
    W2A_EXPECT(dp_u32_wopen(longer, 0x0302) == -1);
    W2A_EXPECT(dp_u32_wstat64(longer, st) == -1);
    W2A_EXPECT(dp_u32_wstat64i32(longer, st) == -1);
    W2A_EXPECT(g_fk_files[cut_file].size == 8);

    W2A_EXPECT(dp_u32_wstat64(kPlain, st) == 0);
    const int fd = dp_u32_wopen(kPlain, 0);
    W2A_EXPECT(fd >= 3 && dp_u32_close(fd) == 0);
    g_use_fs = 0;
}

static void test_bounded_printf(void)
{
    char buf[16];
    W2A_EXPECT(dp_u32_snprintf_s(buf, sizeof(buf), 3, "%s", "abcdef") == -1);
    W2A_EXPECT(strcmp(buf, "abc") == 0);
    W2A_EXPECT(dp_u32_snprintf_s(buf, sizeof(buf), 6, "%s", "abcdef") == 6);
    W2A_EXPECT(strcmp(buf, "abcdef") == 0);
    /* _TRUNCATE keeps what fits. */
    W2A_EXPECT(dp_u32_snprintf_s(buf, 4, 0xFFFFFFFFu, "%s", "abcdef") == -1);
    W2A_EXPECT(strcmp(buf, "abc") == 0);
    /* Too small without _TRUNCATE empties the buffer. */
    W2A_EXPECT(dp_u32_snprintf_s(buf, 4, 10, "%s", "abcdef") == -1);
    W2A_EXPECT(buf[0] == '\0');
    W2A_EXPECT(dp_u32_sprintf_s(buf, 4, "%d", 123456) == -1 && buf[0] == '\0');
    W2A_EXPECT(dp_u32_sprintf_s(buf, sizeof(buf), "%lld %d", 5000000000LL, 7) == 12);
    W2A_EXPECT(strcmp(buf, "5000000000 7") == 0);

    /* Longer than the old 1024-byte scratch buffer. */
    static unsigned short wide[2048];
    static char narrow[1501];
    memset(narrow, 'q', 1500);
    static const unsigned short kFmt[] = {'%', 'h', 's', 0};
    W2A_EXPECT(dp_u32_swprintf(wide, 2048, kFmt, narrow) == 1500);
    W2A_EXPECT(wide[0] == 'q' && wide[1499] == 'q' && wide[1500] == 0);
    W2A_EXPECT(dp_u32_snwprintf_s(wide, 2048, 2, kFmt, narrow) == -1);
    W2A_EXPECT(wide[0] == 'q' && wide[1] == 'q' && wide[2] == 0);
}

/* strftime formats the caller's struct tm, not a fixed string. */
static void test_strftime_uses_format_and_tm(void)
{
    /* sec, min, hour, mday, mon, year, wday, yday, isdst */
    static const int tm[9] = {9, 5, 13, 5, 0, 126, 1, 4, 0};
    char buf[32];
    unsigned long n = dp_u32_strftime(buf, sizeof(buf), "%Y", tm);
    W2A_EXPECT(n == 4u && buf[0] == '2' && buf[1] == '0' && buf[2] == '2' && buf[3] == '6');
}

static void test_string_precision(void)
{
    crtp_narrow_cases(dp_u32_format, CRTP_STAR | CRTP_NUL_TEXT);
    crtp_wide_cases(dp_u32_wformat, CRTP_STAR | CRTP_NUL_TEXT);
}

/* Every name means the file kernel32 takes it for. */
extern char* dp_u32_directory_slot(void);
static void name_open(const char* name)
{
    (void)dp_u32_open(name, 0);
}
static void name_create(const char* name)
{
    (void)dp_u32_close(dp_u32_open(name, 0x0102));
}
static void name_stat(const char* name)
{
    unsigned char st[56];
    (void)dp_u32_stat64(name, st);
}
static void name_remove(const char* name)
{
    (void)dp_u32_remove(name);
}
static void name_rename(const char* name)
{
    (void)dp_u32_rename(name, name);
}
static void names_reset(void)
{
    fk_reset();
    g_use_fs = 1;
}
static void test_names(void)
{
    static const RuntimeCall kCalls[] = {{"open", name_open, 0, 0, 0},
                                         {"create", name_create, 0, 0, 0},
                                         {"stat", name_stat, 1, 0, 0},
                                         {"remove", name_remove, 0, 0, 0},
                                         {"rename", name_rename, 0, 0, 0}};
    check_runtime_names(kCalls, (int)(sizeof(kCalls) / sizeof(kCalls[0])), dp_u32_directory_slot(), names_reset);
}

int main(void)
{
    /* Unbuffered so failed expectations survive a sanitizer abort. */
    setvbuf(stdout, (char*)0, _IONBF, 0);
    test_strftime_uses_format_and_tm();
    test_64bit_seek_and_chsize_guard();
    test_open_stat_rename_remove();
    test_drive_letters_pick_the_volume();
    test_relative_and_volume_paths();
    test_transfers_larger_than_one_syscall();
    test_read_does_not_wait_after_whole_chunks();
    test_wide_names_are_not_substituted();
    test_bounded_printf();
    test_string_precision();
    test_names();
    return w2a_finish("dp_win32_ucrtbase_32");
}
