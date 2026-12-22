/* Deep Pass FIX-dp-win32-libs (gm:s63:02):
 * PE32 ucrtbase_32!_lseeki64, _fseeki64, _ftelli64 must preserve full 64-bit
 * file offsets (> 4 GiB) via SYS_WIN32_EXT_OP op 1 (FileSeek64), and _chsize_s
 * must reject sizes > 0xFFFFFFFFLL instead of truncating to 32 bits (which
 * turned a 4 GiB resize into a 0-byte wipe!). */
#include "w2a_c_check.h"

#include <stdint.h>

extern int dp_u32_install_fd(int fd, unsigned int handle);
extern void* dp_u32_install_file(int idx, int fd);
extern long long dp_u32_lseeki64(int fd, long long off, int origin);
extern int dp_u32_fseeki64(void* f, long long off, int whence);
extern long long dp_u32_ftelli64(void* f);
extern int dp_u32_chsize_s(int fd, long long size);
extern unsigned long dp_u32_strftime(char* dst, unsigned long cap, const char* fmt, const int* tm);

static int64_t g_pos = 0;
static int64_t g_size = 0x200000000LL; /* 8 GiB virtual file */
static int g_seek64_calls = 0;
static int g_truncate_calls = 0;
static uint32_t g_last_truncate_sz = 0;

int dp_u32_syscall(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                   unsigned long long a4)
{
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

/* strftime formats the caller's struct tm, not a fixed string. */
static void test_strftime_uses_format_and_tm(void)
{
    /* sec, min, hour, mday, mon, year, wday, yday, isdst */
    static const int tm[9] = {9, 5, 13, 5, 0, 126, 1, 4, 0};
    char buf[32];
    unsigned long n = dp_u32_strftime(buf, sizeof(buf), "%Y", tm);
    W2A_EXPECT(n == 4u && buf[0] == '2' && buf[1] == '0' && buf[2] == '2' && buf[3] == '6');
}

int main(void)
{
    test_strftime_uses_format_and_tm();
    test_64bit_seek_and_chsize_guard();
    return w2a_finish("dp_win32_ucrtbase_32");
}
