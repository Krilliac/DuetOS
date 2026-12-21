/* Deep Pass FIX-dp-win32-libs (db:s63:01, db:s63:02, db:s63:03, gm:s63:01):
 * Behavioral tests on the shipping 64-bit userland/libs/steam_api/steam_api.c:
 *  - db:s63:02: injective cloud path sanitizer (no "a/b" vs "a_b" collision) +
 *    AppID scoping so distinct games never share cloud filenames.
 *  - db:s63:01 + gm:s63:01: atomic temp-file + rename in FileWrite so an I/O
 *    failure preserves the previous save intact with 0 unlinks of the live path.
 *  - db:s63:03: durable StoreStats/RequestCurrentStats persistence across reload,
 *    and StoreStats returning STEAM_FALSE when backing storage fails. */
#include "w2a_c_check.h"

#define DUETOS_STEAM_HOST_TEST 1

typedef struct
{
    int used;
    char path[256];
    unsigned char data[4096];
    size_t len;
} StFile;

typedef struct
{
    int open;
    int fidx;
    size_t pos;
} StHandle;

static StFile g_sfiles[32];
static StHandle g_shandles[32];
static int g_fail_write = 0;
static int g_fail_create = 0;
static int g_unlinks_on_target = 0;
static char g_watch_target[256];

static void reset_svfs(void)
{
    memset(g_sfiles, 0, sizeof(g_sfiles));
    memset(g_shandles, 0, sizeof(g_shandles));
    g_fail_write = 0;
    g_fail_create = 0;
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

static long long salloc_h(int fidx)
{
    for (int i = 0; i < 32; ++i)
    {
        if (!g_shandles[i].open)
        {
            g_shandles[i].open = 1;
            g_shandles[i].fidx = fidx;
            g_shandles[i].pos = 0;
            return (long long)((1ULL << 12) | (0x100ULL + (unsigned long long)i));
        }
    }
    return -1;
}

static int sh_slot(long long h)
{
    unsigned long long raw = (unsigned long long)h;
    unsigned long long tag = raw & 0xFFFULL;
    if ((raw >> 12) == 0 || tag < 0x100ULL || tag >= 0x120ULL)
        return -1;
    int s = (int)(tag - 0x100ULL);
    return g_shandles[s].open ? s : -1;
}

static long long steam_sys_dispatch(long long nr, long long a1, long long a2, long long a3, long long a4)
{
    if (nr == 180 /* SYS_FILE_MKDIR */)
        return 0;
    if (nr == 18 /* SYS_NOW_NS */)
        return 1000000000LL;
    if (nr == 20 /* SYS_FILE_OPEN */)
    {
        int idx = sfind((const char*)(unsigned long long)a1, (size_t)a2);
        return idx >= 0 ? salloc_h(idx) : -1;
    }
    if (nr == 44 /* SYS_FILE_CREATE */)
    {
        if (g_fail_create)
            return -1;
        const char* p = (const char*)(unsigned long long)a1;
        size_t len = (size_t)a2;
        if (sfind(p, len) >= 0)
            return -1; /* kernel SYS_FILE_CREATE fails if path already exists */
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
    if (nr == 43 /* SYS_FILE_WRITE */)
    {
        if (g_fail_write)
            return -1;
        int s = sh_slot(a1);
        if (s < 0)
            return -1;
        StFile* f = &g_sfiles[g_shandles[s].fidx];
        size_t n = (size_t)a3;
        if (g_shandles[s].pos + n > sizeof(f->data))
            return -1;
        memcpy(f->data + g_shandles[s].pos, (const void*)(unsigned long long)a2, n);
        g_shandles[s].pos += n;
        if (g_shandles[s].pos > f->len)
            f->len = g_shandles[s].pos;
        return (long long)n;
    }
    if (nr == 21 /* SYS_FILE_READ */)
    {
        int s = sh_slot(a1);
        if (s < 0)
            return -1;
        StFile* f = &g_sfiles[g_shandles[s].fidx];
        if (g_shandles[s].pos >= f->len)
            return 0;
        size_t avail = f->len - g_shandles[s].pos;
        size_t n = (size_t)a3 < avail ? (size_t)a3 : avail;
        memcpy((void*)(unsigned long long)a2, f->data + g_shandles[s].pos, n);
        g_shandles[s].pos += n;
        return (long long)n;
    }
    if (nr == 24 /* SYS_FILE_FSTAT */)
    {
        int s = sh_slot(a1);
        if (s < 0)
            return -1;
        unsigned long long sz = g_sfiles[g_shandles[s].fidx].len;
        memcpy((void*)(unsigned long long)a2, &sz, sizeof(sz));
        return 0;
    }
    if (nr == 22 /* SYS_FILE_CLOSE */)
    {
        int s = sh_slot(a1);
        if (s >= 0)
            g_shandles[s].open = 0;
        return 0;
    }
    if (nr == 143 /* SYS_FILE_UNLINK */)
    {
        const char* p = (const char*)(unsigned long long)a1;
        size_t len = (size_t)a2;
        if (g_watch_target[0] != '\0' && strlen(g_watch_target) == len && memcmp(g_watch_target, p, len) == 0)
            ++g_unlinks_on_target;
        int idx = sfind(p, len);
        if (idx < 0)
            return -1;
        g_sfiles[idx].used = 0;
        return 0;
    }
    if (nr == 144 /* SYS_FILE_RENAME */)
    {
        const char* src = (const char*)(unsigned long long)a1;
        size_t slen = (size_t)a2;
        const char* dst = (const char*)(unsigned long long)a3;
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
    if (nr == 151 /* SYS_FILE_QUERY_ATTRIBUTES */)
    {
        return sfind((const char*)(unsigned long long)a1, (size_t)a2) >= 0 ? 0 : -1;
    }
    return -1;
}

static long long steam_sys0(long long nr)
{
    return steam_sys_dispatch(nr, 0, 0, 0, 0);
}
static long long steam_sys1(long long nr, long long a1)
{
    return steam_sys_dispatch(nr, a1, 0, 0, 0);
}
static long long steam_sys2(long long nr, long long a1, long long a2)
{
    return steam_sys_dispatch(nr, a1, a2, 0, 0);
}
static long long steam_sys3(long long nr, long long a1, long long a2, long long a3)
{
    return steam_sys_dispatch(nr, a1, a2, a3, 0);
}
static long long steam_sys4(long long nr, long long a1, long long a2, long long a3, long long a4)
{
    return steam_sys_dispatch(nr, a1, a2, a3, a4);
}

#define __declspec(x)
#include "../../userland/libs/steam_api/steam_api.c"
#undef __declspec

static void test_cloud_no_collision_and_appid_isolation(void)
{
    reset_svfs();
    g_steam_appid = 480u;
    g_steam_cloud_dir_ready = 0;

    W2A_EXPECT(srs_FileWrite((void*)0, "a/b.sav", "SLASH", 5) == STEAM_TRUE);
    W2A_EXPECT(srs_FileWrite((void*)0, "a_b.sav", "UNDER", 5) == STEAM_TRUE);

    char b1[16] = {0}, b2[16] = {0};
    W2A_EXPECT(srs_FileRead((void*)0, "a/b.sav", b1, 5) == 5);
    W2A_EXPECT(srs_FileRead((void*)0, "a_b.sav", b2, 5) == 5);
    W2A_EXPECT(memcmp(b1, "SLASH", 5) == 0);
    W2A_EXPECT(memcmp(b2, "UNDER", 5) == 0);

    /* Distinct AppID must NOT see AppID 480's save under the same relative name. */
    g_steam_appid = 570u;
    W2A_EXPECT(srs_FileExists((void*)0, "a_b.sav") == STEAM_FALSE);
    W2A_EXPECT(srs_FileWrite((void*)0, "a_b.sav", "OTHER", 5) == STEAM_TRUE);
    g_steam_appid = 480u;
    memset(b2, 0, sizeof(b2));
    W2A_EXPECT(srs_FileRead((void*)0, "a_b.sav", b2, 5) == 5);
    W2A_EXPECT(memcmp(b2, "UNDER", 5) == 0);
}

static void test_cloud_atomic_replace_preserves_old_on_error(void)
{
    reset_svfs();
    g_steam_appid = 480u;
    g_steam_cloud_dir_ready = 0;

    W2A_EXPECT(srs_FileWrite((void*)0, "save.dat", "GOODSAVE", 8) == STEAM_TRUE);
    /* Locate the live file path so we can assert it is NEVER unlinked. */
    int live = -1;
    for (int i = 0; i < 32; ++i)
    {
        if (g_sfiles[i].used)
        {
            live = i;
            break;
        }
    }
    W2A_EXPECT(live >= 0);
    if (live >= 0)
        strncpy(g_watch_target, g_sfiles[live].path, sizeof(g_watch_target) - 1u);

    g_fail_write = 1;
    W2A_EXPECT(srs_FileWrite((void*)0, "save.dat", "BADWRITE", 8) == STEAM_FALSE);
    W2A_EXPECT(g_unlinks_on_target == 0);

    g_fail_write = 0;
    char out[16] = {0};
    W2A_EXPECT(srs_FileRead((void*)0, "save.dat", out, 8) == 8);
    W2A_EXPECT(memcmp(out, "GOODSAVE", 8) == 0);
}

static void test_stats_and_achievements_persist(void)
{
    reset_svfs();
    memset(g_stats, 0, sizeof(g_stats));
    memset(g_achs, 0, sizeof(g_achs));
    g_steam_appid = 480u;
    g_steam_cloud_dir_ready = 0;

    W2A_EXPECT(sus_SetStatInt32((void*)0, "kills", 42) == STEAM_TRUE);
    W2A_EXPECT(sus_SetStatFloat((void*)0, "accuracy", 0.75f) == STEAM_TRUE);
    W2A_EXPECT(sus_SetAchievement((void*)0, "ACH_FIRST_WIN") == STEAM_TRUE);
    W2A_EXPECT(sus_StoreStats((void*)0) == STEAM_TRUE);

    /* Simulate process restart by wiping in-memory tables and calling RequestCurrentStats. */
    memset(g_stats, 0, sizeof(g_stats));
    memset(g_achs, 0, sizeof(g_achs));
    W2A_EXPECT(sus_RequestCurrentStats((void*)0) == STEAM_TRUE);

    i32 kills = 0;
    float acc = 0.0f;
    steam_bool ach = STEAM_FALSE;
    W2A_EXPECT(sus_GetStatInt32((void*)0, "kills", &kills) == STEAM_TRUE && kills == 42);
    W2A_EXPECT(sus_GetStatFloat((void*)0, "accuracy", &acc) == STEAM_TRUE && acc > 0.74f && acc < 0.76f);
    W2A_EXPECT(sus_GetAchievement((void*)0, "ACH_FIRST_WIN", &ach) == STEAM_TRUE && ach == STEAM_TRUE);

    /* Backing storage failure must cause StoreStats to return STEAM_FALSE. */
    g_fail_write = 1;
    W2A_EXPECT(sus_StoreStats((void*)0) == STEAM_FALSE);
}

int main(void)
{
    test_cloud_no_collision_and_appid_isolation();
    test_cloud_atomic_replace_preserves_old_on_error();
    test_stats_and_achievements_persist();
    return w2a_finish("dp_win32_steam");
}
