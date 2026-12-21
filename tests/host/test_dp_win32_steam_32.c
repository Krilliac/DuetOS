/* Deep Pass FIX-dp-win32-libs (db:s63:01, db:s63:02, db:s63:03, gm:s63:01):
 * Behavioral parity tests on the shipping 32-bit userland/libs/steam_api_32/steam_api_32.c. */
#include "w2a_c_check.h"

#define DUETOS_STEAM32_HOST_TEST 1

typedef struct
{
    int used;
    char path[256];
    unsigned char data[4096];
    size_t len;
} St32File;

typedef struct
{
    int open;
    int fidx;
    size_t pos;
} St32Handle;

static St32File g_sfiles[32];
static St32Handle g_shandles[32];
static int g_fail_write = 0;
static int g_unlinks_on_target = 0;
static char g_watch_target[256];

static void reset_svfs(void)
{
    memset(g_sfiles, 0, sizeof(g_sfiles));
    memset(g_shandles, 0, sizeof(g_shandles));
    g_fail_write = 0;
    g_unlinks_on_target = 0;
    g_watch_target[0] = '\0';
}

static int sfind(const char* p, size_t len)
{
    for (int i = 0; i < 32; ++i)
    {
        if (g_sfiles[i].used && strlen(g_sfiles[i].path) == len && memcmp(g_sfiles[i].path, p, len) == 0)
            return i;
    }
    return -1;
}

static int salloc_h(int fidx)
{
    for (int i = 0; i < 32; ++i)
    {
        if (!g_shandles[i].open)
        {
            g_shandles[i].open = 1;
            g_shandles[i].fidx = fidx;
            g_shandles[i].pos = 0;
            return (int)((1u << 12) | (0x100u + (unsigned)i));
        }
    }
    return -1;
}

static int sh_slot(unsigned h)
{
    unsigned tag = h & 0xFFFu;
    if ((h >> 12) == 0u || tag < 0x100u || tag >= 0x120u)
        return -1;
    int s = (int)(tag - 0x100u);
    return g_shandles[s].open ? s : -1;
}

static int s32_dispatch(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                        unsigned long long a4)
{
    if (nr == 180u /* SYS_FILE_MKDIR */)
        return 0;
    if (nr == 18u /* SYS_NOW_NS */)
        return 1000000;
    if (nr == 20u /* SYS_FILE_OPEN */)
    {
        int idx = sfind((const char*)a1, (size_t)a2);
        return idx >= 0 ? salloc_h(idx) : -1;
    }
    if (nr == 44u /* SYS_FILE_CREATE */)
    {
        const char* p = (const char*)a1;
        size_t len = (size_t)a2;
        if (sfind(p, len) >= 0)
            return -1;
        for (int i = 0; i < 32; ++i)
        {
            if (!g_sfiles[i].used)
            {
                g_sfiles[i].used = 1;
                size_t n = len < sizeof(g_sfiles[i].path) - 1u ? len : sizeof(g_sfiles[i].path) - 1u;
                memcpy(g_sfiles[i].path, p, n);
                g_sfiles[i].path[n] = '\0';
                g_sfiles[i].len = 0;
                return salloc_h(i);
            }
        }
        return -1;
    }
    if (nr == 43u /* SYS_FILE_WRITE */)
    {
        if (g_fail_write)
            return -1;
        int s = sh_slot((unsigned)a1);
        if (s < 0)
            return -1;
        St32File* f = &g_sfiles[g_shandles[s].fidx];
        size_t n = (size_t)a3;
        if (g_shandles[s].pos + n > sizeof(f->data))
            return -1;
        memcpy(f->data + g_shandles[s].pos, (const void*)a2, n);
        g_shandles[s].pos += n;
        if (g_shandles[s].pos > f->len)
            f->len = g_shandles[s].pos;
        return (int)n;
    }
    if (nr == 21u /* SYS_FILE_READ */)
    {
        int s = sh_slot((unsigned)a1);
        if (s < 0)
            return -1;
        St32File* f = &g_sfiles[g_shandles[s].fidx];
        if (g_shandles[s].pos >= f->len)
            return 0;
        size_t avail = f->len - g_shandles[s].pos;
        size_t n = (size_t)a3 < avail ? (size_t)a3 : avail;
        memcpy((void*)a2, f->data + g_shandles[s].pos, n);
        g_shandles[s].pos += n;
        return (int)n;
    }
    if (nr == 24u /* SYS_FILE_FSTAT */)
    {
        int s = sh_slot((unsigned)a1);
        if (s < 0)
            return -1;
        unsigned long long sz = g_sfiles[g_shandles[s].fidx].len;
        memcpy((void*)a2, &sz, sizeof(sz));
        return 0;
    }
    if (nr == 22u /* SYS_FILE_CLOSE */)
    {
        int s = sh_slot((unsigned)a1);
        if (s >= 0)
            g_shandles[s].open = 0;
        return 0;
    }
    if (nr == 143u /* SYS_FILE_UNLINK */)
    {
        const char* p = (const char*)a1;
        size_t len = (size_t)a2;
        if (g_watch_target[0] != '\0' && strlen(g_watch_target) == len && memcmp(g_watch_target, p, len) == 0)
            ++g_unlinks_on_target;
        int idx = sfind(p, len);
        if (idx < 0)
            return -1;
        g_sfiles[idx].used = 0;
        return 0;
    }
    if (nr == 144u /* SYS_FILE_RENAME */)
    {
        const char* src = (const char*)a1;
        size_t slen = (size_t)a2;
        const char* dst = (const char*)a3;
        size_t dlen = (size_t)a4;
        int si = sfind(src, slen);
        if (si < 0)
            return -1;
        int di = sfind(dst, dlen);
        if (di >= 0 && di != si)
            g_sfiles[di].used = 0;
        size_t n = dlen < sizeof(g_sfiles[si].path) - 1u ? dlen : sizeof(g_sfiles[si].path) - 1u;
        memcpy(g_sfiles[si].path, dst, n);
        g_sfiles[si].path[n] = '\0';
        return 0;
    }
    if (nr == 151u /* SYS_FILE_QUERY_ATTRIBUTES */)
    {
        return sfind((const char*)a1, (size_t)a2) >= 0 ? 0 : -1;
    }
    return -1;
}

static int duet_syscall0(unsigned nr)
{
    return s32_dispatch(nr, 0, 0, 0, 0);
}
static int duet_syscall1(unsigned nr, unsigned long long a1)
{
    return s32_dispatch(nr, a1, 0, 0, 0);
}
static int duet_syscall2(unsigned nr, unsigned long long a1, unsigned long long a2)
{
    return s32_dispatch(nr, a1, a2, 0, 0);
}
static int duet_syscall3(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3)
{
    return s32_dispatch(nr, a1, a2, a3, 0);
}
static int duet_syscall4(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4)
{
    return s32_dispatch(nr, a1, a2, a3, a4);
}

#define __declspec(x)
#define __stdcall
#include "../../userland/libs/steam_api_32/steam_api_32.c"
#undef __stdcall
#undef __declspec

static void test_steam32_cloud_and_stats(void)
{
    reset_svfs();
    g_steam_appid = 480u;
    g_steam_cloud_dir_ready = 0;

    W2A_EXPECT(srs_FileWrite((void*)0, "a/b.sav", "SLASH", 5) == STEAM_TRUE);
    W2A_EXPECT(srs_FileWrite((void*)0, "a_b.sav", "UNDER", 5) == STEAM_TRUE);
    char b1[16] = {0}, b2[16] = {0};
    W2A_EXPECT(srs_FileRead((void*)0, "a/b.sav", b1, 5) == 5 && memcmp(b1, "SLASH", 5) == 0);
    W2A_EXPECT(srs_FileRead((void*)0, "a_b.sav", b2, 5) == 5 && memcmp(b2, "UNDER", 5) == 0);

    int live = -1;
    for (int i = 0; i < 32; ++i)
    {
        if (g_sfiles[i].used && strstr(g_sfiles[i].path, "a_b.sav") != (char*)0)
        {
            live = i;
            break;
        }
    }
    if (live >= 0)
        strncpy(g_watch_target, g_sfiles[live].path, sizeof(g_watch_target) - 1u);

    g_fail_write = 1;
    W2A_EXPECT(srs_FileWrite((void*)0, "a_b.sav", "BROKEN", 6) == STEAM_FALSE);
    W2A_EXPECT(g_unlinks_on_target == 0);
    g_fail_write = 0;
    memset(b2, 0, sizeof(b2));
    W2A_EXPECT(srs_FileRead((void*)0, "a_b.sav", b2, 5) == 5 && memcmp(b2, "UNDER", 5) == 0);

    /* Stats persistence round-trip */
    memset(g_stats, 0, sizeof(g_stats));
    memset(g_achs, 0, sizeof(g_achs));
    W2A_EXPECT(sus_SetStatInt32((void*)0, "score", 999) == STEAM_TRUE);
    W2A_EXPECT(sus_SetAchievement((void*)0, "ACH_32") == STEAM_TRUE);
    W2A_EXPECT(sus_StoreStats((void*)0) == STEAM_TRUE);

    memset(g_stats, 0, sizeof(g_stats));
    memset(g_achs, 0, sizeof(g_achs));
    W2A_EXPECT(sus_RequestCurrentStats((void*)0) == STEAM_TRUE);
    i32 score = 0;
    steam_bool ach = STEAM_FALSE;
    W2A_EXPECT(sus_GetStatInt32((void*)0, "score", &score) == STEAM_TRUE && score == 999);
    W2A_EXPECT(sus_GetAchievement((void*)0, "ACH_32", &ach) == STEAM_TRUE && ach == STEAM_TRUE);

    g_fail_write = 1;
    W2A_EXPECT(sus_StoreStats((void*)0) == STEAM_FALSE);
}

int main(void)
{
    test_steam32_cloud_and_stats();
    return w2a_finish("dp_win32_steam_32");
}
