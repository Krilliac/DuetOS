/*
 * userland/libs/steam_api_32/steam_api_32.c
 *
 * Clean-room open-source DuetOS Steamworks API shim (`steam_api.dll`,
 * PE32 i386). Implements the public offline Steamworks C/C++ ABI so
 * 32-bit DRM-free Steam games run cleanly offline on DuetOS with real
 * FAT32-backed `ISteamRemoteStorage` cloud saves (`/disk/0/steam_cloud/`),
 * in-memory `ISteamUserStats` achievements/stats, and `steam_appid.txt`
 * AppID loading.
 *
 * Strictly clean-room public API shim — no DRM bypassing or circumvention.
 *
 * i386 ABI notes:
 *   - Public C exports (`SteamAPI_*`, `SteamInternal_*`, `SteamUser`, ...)
 *     use `__cdecl` (clang's default on `--target=i686-pc-windows-msvc`).
 *   - C++ virtual methods in interface vtables use `__thiscall` (`this` in
 *     `ecx`, callee cleans stack arguments). Known slots match exact arity
 *     so `ret N` balances the caller's stack cleanly.
 *   - Freestanding `-nostdlib`: defines `int _fltused = 0` and avoids
 *     64-bit integer division (`__aulldiv`).
 */

#ifndef DUETOS_STEAM32_HOST_TEST
#include "../common/duet32_syscall.h"
#endif
#include "../steam_api/steam_appid_parse.h"
#include "../steam_api/steam_stats_codec.h"

__attribute__((used)) int _fltused = 0;

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef int i32;
typedef unsigned long long u64;
typedef long long i64;
typedef u8 steam_bool;

#define STEAM_TRUE ((steam_bool)1)
#define STEAM_FALSE ((steam_bool)0)
#define STEAM_NULL ((void*)0)
#ifdef DUETOS_STEAM32_HOST_TEST
#define STEAM_THISCALL
typedef unsigned long long steam32_uarg_t;
#else
#define STEAM_THISCALL __attribute__((thiscall))
typedef unsigned steam32_uarg_t;
#endif

/* Deterministic offline local SteamID64:
 * Universe=1 (Public), Type=1 (Individual), Instance=1 (Desktop), AccountID=1. */
#define DUET_STEAM_LOCAL_ID 0x0110000100000001ULL
#define DUET_STEAM_DEFAULT_APPID 480u
#define DUET_STEAM_PROCENV_ENV_VA 0x65000400u

/* ------------------------------------------------------------------
 * Freestanding string & wall-clock helpers (0 64-bit divisions)
 * ------------------------------------------------------------------ */

static u32 steam32_strlen(const char* s)
{
    u32 n = 0u;
    if (!s)
        return 0u;
    while (s[n] != '\0')
        ++n;
    return n;
}

static int steam32_streq(const char* a, const char* b)
{
    if (!a || !b)
        return 0;
    while (*a != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static int steam32_startswith(const char* s, const char* prefix)
{
    if (!s || !prefix)
        return 0;
    while (*prefix != '\0')
    {
        if (*s++ != *prefix++)
            return 0;
    }
    return 1;
}

static void steam32_copy_str(char* dst, u32 cap, const char* src)
{
    if (!dst || cap == 0u)
        return;
    u32 i = 0u;
    if (src)
    {
        for (; i + 1u < cap && src[i] != '\0'; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
}

static u32 steam32_now_unix_sec(void)
{
    struct
    {
        u16 wYear;
        u16 wMonth;
        u16 wDayOfWeek;
        u16 wDay;
        u16 wHour;
        u16 wMinute;
        u16 wSecond;
        u16 wMilliseconds;
    } st;
    if (duet_syscall1(40 /* SYS_GETTIME_ST */, (unsigned)(unsigned long)&st) != 0 || st.wYear < 1970u)
        return 1767225600u;
    u32 y = (u32)st.wYear;
    u32 m = (u32)st.wMonth;
    u32 d = (u32)st.wDay;
    if (m <= 2u)
    {
        --y;
        m += 12u;
    }
    u32 days = 365u * y + y / 4u - y / 100u + y / 400u + (153u * (m - 3u) + 2u) / 5u + d - 719469u;
    return days * 86400u + (u32)st.wHour * 3600u + (u32)st.wMinute * 60u + (u32)st.wSecond;
}

/* ------------------------------------------------------------------
 * Global offline Steamworks state
 * ------------------------------------------------------------------ */

static int g_steam_initialized = 0;
static u32 g_steam_appid = 0u;
static u32 g_steam_init_sec = 0u;
static u32 g_steam_init_counter = 1u;
static int g_steam_cloud_dir_ready = 0;

#define DUET_STEAM_MAX_CLOUD_INDEX 32u
#define DUET_STEAM_MAX_CALLBACKS 32u

struct SteamCloudIndexSlot
{
    int in_use;
    i32 size;
    char rel_name[64];
};

struct SteamCallbackEntry
{
    int in_use;
    void* callback_obj;
    i32 callback_id;
};

static struct SteamStatSlot g_stats[DUET_STEAM_MAX_STATS];
static struct SteamAchSlot g_achs[DUET_STEAM_MAX_ACHS];
static struct SteamCloudIndexSlot g_cloud_index[DUET_STEAM_MAX_CLOUD_INDEX];
static struct SteamCallbackEntry g_callbacks[DUET_STEAM_MAX_CALLBACKS];
static u8 g_stats_io_buf[DUET_STEAM_STATS_BUF_CAP];
static u32 g_steam_tmp_seq = 1u;

/* ------------------------------------------------------------------
 * AppID discovery (`steam_appid.txt` + `SteamAppId` env fallback)
 * ------------------------------------------------------------------ */

static u32 steam32_try_read_appid_file(const char* path)
{
    const u32 plen = steam32_strlen(path);
    if (plen == 0u)
        return 0u;
    const int h = duet_syscall2(20 /* SYS_FILE_OPEN */, (unsigned)(unsigned long)path, plen);
    if (h < 0)
        return 0u;
    char buf[64];
    const int got = duet_syscall3(21 /* SYS_FILE_READ */, (unsigned)h, (unsigned)(unsigned long)buf, sizeof(buf));
    (void)duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);
    if (got <= 0)
        return 0u;
    return DuetSteamParseAppIdText(buf, (u32)got);
}

static u32 steam32_try_read_appid_env(void)
{
    const u16* env = (const u16*)(unsigned long)DUET_STEAM_PROCENV_ENV_VA;
    static const char kKey[] = "SteamAppId=";
    unsigned idx = 0u;
    while (idx < 200u && env[idx] != 0u)
    {
        unsigned start = idx;
        while (idx < 200u && env[idx] != 0u)
            ++idx;
        unsigned len = idx - start;
        if (len > 11u)
        {
            int match = 1;
            for (unsigned k = 0u; k < 11u; ++k)
            {
                u16 wc = env[start + k];
                char c = (wc < 128u) ? (char)wc : 0;
                char want = kKey[k];
                if (c >= 'A' && c <= 'Z')
                    c = (char)(c + 32);
                if (want >= 'A' && want <= 'Z')
                    want = (char)(want + 32);
                if (c != want)
                {
                    match = 0;
                    break;
                }
            }
            if (match)
            {
                char val[32];
                unsigned vlen = 0u;
                for (unsigned k = 11u; k < len && vlen + 1u < (unsigned)sizeof(val); ++k)
                    val[vlen++] = (env[start + k] < 128u) ? (char)env[start + k] : '?';
                val[vlen] = '\0';
                u32 parsed = DuetSteamParseAppIdText(val, vlen);
                if (parsed != 0u)
                    return parsed;
            }
        }
        ++idx;
    }
    return 0u;
}

static void steam32_ensure_appid_loaded(void)
{
    if (g_steam_appid != 0u)
        return;
    static const char* const kPaths[3] = {
        "/disk/0/steam_appid.txt",
        "/steam_appid.txt",
        "steam_appid.txt",
    };
    for (u32 i = 0u; i < 3u; ++i)
    {
        u32 id = steam32_try_read_appid_file(kPaths[i]);
        if (id != 0u)
        {
            g_steam_appid = id;
            return;
        }
    }
    u32 env_id = steam32_try_read_appid_env();
    g_steam_appid = (env_id != 0u) ? env_id : DUET_STEAM_DEFAULT_APPID;
}

static void steam32_ensure_cloud_dir(void)
{
    if (g_steam_cloud_dir_ready)
        return;
    static const char kDir[] = "/disk/0/steam_cloud";
    (void)duet_syscall2(180 /* SYS_FILE_MKDIR */, (steam32_uarg_t)(unsigned long)kDir, (unsigned)(sizeof(kDir) - 1u));
    g_steam_cloud_dir_ready = 1;
}

static steam_bool steam32_atomic_write_path(const char* kpath, u32 plen, const void* pvData, u32 cubData)
{
    char tmp[240];
    if (!kpath || plen == 0u || plen + 7u >= (u32)sizeof(tmp))
        return STEAM_FALSE;
    static const char kHex[] = "0123456789ABCDEF";
    const u32 seq = g_steam_tmp_seq++;
    for (u32 i = 0u; i < plen; ++i)
        tmp[i] = kpath[i];
    u32 tlen = plen;
    tmp[tlen++] = '.';
    tmp[tlen++] = 't';
    tmp[tlen++] = kHex[(seq >> 12) & 0xFu];
    tmp[tlen++] = kHex[(seq >> 8) & 0xFu];
    tmp[tlen++] = kHex[(seq >> 4) & 0xFu];
    tmp[tlen++] = kHex[seq & 0xFu];
    tmp[tlen] = '\0';

    steam32_ensure_cloud_dir();
    /* Only unlink a stale staging temp file, NEVER the live destination path. */
    (void)duet_syscall2(143 /* SYS_FILE_UNLINK */, (steam32_uarg_t)(unsigned long)tmp, tlen);

    const int h = duet_syscall4(44 /* SYS_FILE_CREATE */, (steam32_uarg_t)(unsigned long)tmp, tlen, 0u, 0u);
    if (h < 0)
        return STEAM_FALSE;

    const u8* src = (const u8*)pvData;
    u32 written = 0u;
    while (written < cubData)
    {
        const int rc = duet_syscall3(43 /* SYS_FILE_WRITE */, (unsigned)h,
                                     (steam32_uarg_t)(unsigned long)(src + written), cubData - written);
        if (rc <= 0)
        {
            (void)duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);
            (void)duet_syscall2(143 /* SYS_FILE_UNLINK */, (steam32_uarg_t)(unsigned long)tmp, tlen);
            return STEAM_FALSE;
        }
        written += (u32)rc;
    }
    (void)duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);

    if (duet_syscall4(144 /* SYS_FILE_RENAME */, (steam32_uarg_t)(unsigned long)tmp, tlen,
                      (steam32_uarg_t)(unsigned long)kpath, plen) != 0)
    {
        (void)duet_syscall2(143 /* SYS_FILE_UNLINK */, (steam32_uarg_t)(unsigned long)tmp, tlen);
        return STEAM_FALSE;
    }
    return STEAM_TRUE;
}

static void steam32_cloud_index_record(const char* rel_name, i32 size)
{
    if (!rel_name || rel_name[0] == '\0')
        return;
    int free_slot = -1;
    for (u32 i = 0u; i < DUET_STEAM_MAX_CLOUD_INDEX; ++i)
    {
        if (g_cloud_index[i].in_use && steam32_streq(g_cloud_index[i].rel_name, rel_name))
        {
            g_cloud_index[i].size = size;
            return;
        }
        if (!g_cloud_index[i].in_use && free_slot < 0)
            free_slot = (int)i;
    }
    if (free_slot >= 0)
    {
        g_cloud_index[free_slot].in_use = 1;
        g_cloud_index[free_slot].size = size;
        steam32_copy_str(g_cloud_index[free_slot].rel_name, (u32)sizeof(g_cloud_index[free_slot].rel_name), rel_name);
    }
}

static void steam32_cloud_index_remove(const char* rel_name)
{
    for (u32 i = 0u; i < DUET_STEAM_MAX_CLOUD_INDEX; ++i)
    {
        if (g_cloud_index[i].in_use && steam32_streq(g_cloud_index[i].rel_name, rel_name))
            g_cloud_index[i].in_use = 0;
    }
}

/* ------------------------------------------------------------------
 * Exact-arity __thiscall fallback stubs (i386 callee stack cleanup)
 * ------------------------------------------------------------------ */

static u32 STEAM_THISCALL steam_vstub_zero_0(void* self)
{
    (void)self;
    return 0u;
}

static u32 STEAM_THISCALL steam_vstub_zero_1(void* self, u32 a1)
{
    (void)self;
    (void)a1;
    return 0u;
}

static u32 STEAM_THISCALL steam_vstub_zero_2(void* self, u32 a1, u32 a2)
{
    (void)self;
    (void)a1;
    (void)a2;
    return 0u;
}

static u32 STEAM_THISCALL steam_vstub_zero_3(void* self, u32 a1, u32 a2, u32 a3)
{
    (void)self;
    (void)a1;
    (void)a2;
    (void)a3;
    return 0u;
}

static u32 STEAM_THISCALL steam_vstub_zero_4(void* self, u32 a1, u32 a2, u32 a3, u32 a4)
{
    (void)self;
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    return 0u;
}

static u32 STEAM_THISCALL steam_vstub_zero_5(void* self, u32 a1, u32 a2, u32 a3, u32 a4, u32 a5)
{
    (void)self;
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    (void)a5;
    return 0u;
}

static const char* STEAM_THISCALL steam_vstub_empty_str_1(void* self, u32 a1)
{
    (void)self;
    (void)a1;
    return "";
}

static void* steam32_lookup_interface(const char* version);

/* ------------------------------------------------------------------
 * ISteamUser (SteamUser016..023)
 * ------------------------------------------------------------------ */

static i32 STEAM_THISCALL su_GetHSteamUser(void* self)
{
    (void)self;
    return 1;
}

static steam_bool STEAM_THISCALL su_BLoggedOn(void* self)
{
    (void)self;
    return STEAM_TRUE;
}

/* MSVC i386 C++ __thiscall ABI for non-POD CSteamID (8-byte struct with ctor):
 * caller passes hidden sret pointer as first stack arg ([esp+4]), callee writes
 * *out_id, returns out_id in eax, and cleans the 4-byte arg with `ret 4`. */
static u64* STEAM_THISCALL su_GetSteamID_cpp(void* self, u64* out_id)
{
    (void)self;
    if (out_id != STEAM_NULL)
        *out_id = DUET_STEAM_LOCAL_ID;
    return out_id;
}

static steam_bool STEAM_THISCALL su_GetUserDataFolder(void* self, char* pchBuffer, i32 cubBuffer)
{
    (void)self;
    if (!pchBuffer || cubBuffer <= 0)
        return STEAM_FALSE;
    steam32_copy_str(pchBuffer, (u32)cubBuffer, "X:\\steam_cloud");
    return STEAM_TRUE;
}

static u32 STEAM_THISCALL su_GetAuthSessionTicket(void* self, void* pTicket, i32 cbMaxTicket, u32* pcbTicket,
                                                  const void* pIdentity)
{
    (void)self;
    (void)pIdentity;
    if (pTicket && cbMaxTicket >= 16)
    {
        u8* p = (u8*)pTicket;
        for (int i = 0; i < 16; ++i)
            p[i] = (u8)(0xA0 + i);
        if (pcbTicket)
            *pcbTicket = 16u;
        return 1u;
    }
    if (pcbTicket)
        *pcbTicket = 0u;
    return 0u;
}

static void* const g_vtable_user[48] = {
    (void*)su_GetHSteamUser,        /* 0: GetHSteamUser() */
    (void*)su_BLoggedOn,            /* 1: BLoggedOn() */
    (void*)su_GetSteamID_cpp,       /* 2: GetSteamID() */
    (void*)steam_vstub_zero_5,      /* 3: InitiateGameConnection */
    (void*)steam_vstub_zero_2,      /* 4: TerminateGameConnection */
    (void*)steam_vstub_zero_3,      /* 5: TrackAppUsageEvent */
    (void*)su_GetUserDataFolder,    /* 6: GetUserDataFolder(buf, cap) */
    (void*)steam_vstub_zero_0,      /* 7: StartVoiceRecording() */
    (void*)steam_vstub_zero_0,      /* 8: StopVoiceRecording() */
    (void*)steam_vstub_zero_3,      /* 9: GetAvailableVoice */
    (void*)steam_vstub_zero_5,      /* 10: GetVoice */
    (void*)steam_vstub_zero_5,      /* 11: DecompressVoice */
    (void*)steam_vstub_zero_0,      /* 12: GetVoiceOptimalSampleRate() */
    (void*)su_GetAuthSessionTicket, /* 13: GetAuthSessionTicket */
    (void*)steam_vstub_zero_4,      /* 14: BeginAuthSession */
    (void*)steam_vstub_zero_2,      /* 15: EndAuthSession(u64) */
    (void*)steam_vstub_zero_1,      /* 16: CancelAuthTicket(u32) */
    (void*)steam_vstub_zero_3,      /* 17: UserHasLicenseForApp(u64, u32) -> 0 HasLicense */
    (void*)steam_vstub_zero_0,      /* 18: BIsBehindNAT() */
    (void*)steam_vstub_zero_4,      /* 19: AdvertiseGame */
    (void*)steam_vstub_zero_2,      /* 20: RequestEncryptedAppTicket */
    (void*)steam_vstub_zero_3,      /* 21: GetEncryptedAppTicket */
    (void*)steam_vstub_zero_2,      /* 22: GetGameBadgeLevel */
    (void*)steam_vstub_zero_0,      /* 23: GetPlayerSteamLevel() */
    (void*)steam_vstub_zero_1,      /* 24: RequestStoreAuthURL */
    (void*)steam_vstub_zero_0,      /* 25: BIsPhoneVerified() */
    (void*)steam_vstub_zero_0,      /* 26: BIsTwoFactorEnabled() */
    (void*)steam_vstub_zero_0,      /* 27: BIsPhoneIdentifying() */
    (void*)steam_vstub_zero_0,      /* 28: BIsPhoneRequiringVerification() */
    (void*)steam_vstub_zero_0,      /* 29: GetMarketEligibility() */
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
};
static struct
{
    void* const* vtbl;
} g_obj_user = {g_vtable_user};

/* ------------------------------------------------------------------
 * ISteamFriends (SteamFriends013..017)
 * ------------------------------------------------------------------ */

static const char* STEAM_THISCALL sf_GetPersonaName(void* self)
{
    (void)self;
    return "DuetOS Player";
}

static i32 STEAM_THISCALL sf_GetPersonaState(void* self)
{
    (void)self;
    return 1; /* k_EPersonaStateOnline */
}

static i32 STEAM_THISCALL sf_GetFriendCount(void* self, i32 flags)
{
    (void)self;
    (void)flags;
    return 0;
}

static void* const g_vtable_friends[64] = {
    (void*)sf_GetPersonaName,  /* 0: GetPersonaName() */
    (void*)steam_vstub_zero_1, /* 1: SetPersonaName(name) */
    (void*)sf_GetPersonaState, /* 2: GetPersonaState() */
    (void*)sf_GetFriendCount,  /* 3: GetFriendCount(flags) */
    (void*)steam_vstub_zero_3, /* 4: GetFriendByIndex(sret, idx, flags) */
    (void*)steam_vstub_zero_2, /* 5: GetFriendRelationship(u64) */
    (void*)steam_vstub_zero_2, /* 6: GetFriendPersonaState(u64) */
    (void*)steam_vstub_zero_2, /* 7: GetFriendPersonaName(u64) */
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
};
static struct
{
    void* const* vtbl;
} g_obj_friends = {g_vtable_friends};

/* ------------------------------------------------------------------
 * ISteamUtils (SteamUtils007..010)
 * ------------------------------------------------------------------ */

static u32 STEAM_THISCALL sutil_GetSecondsSinceAppActive(void* self)
{
    (void)self;
    u32 now = steam32_now_unix_sec();
    if (g_steam_init_sec == 0u || now <= g_steam_init_sec)
        return 0u;
    return now - g_steam_init_sec;
}

static u32 STEAM_THISCALL sutil_GetSecondsSinceComputerActive(void* self)
{
    (void)self;
    return sutil_GetSecondsSinceAppActive(self);
}

static i32 STEAM_THISCALL sutil_GetConnectedUniverse(void* self)
{
    (void)self;
    return 1; /* k_EUniversePublic */
}

static u32 STEAM_THISCALL sutil_GetServerRealTime(void* self)
{
    (void)self;
    return steam32_now_unix_sec();
}

static const char* STEAM_THISCALL sutil_GetIPCountry(void* self)
{
    (void)self;
    return "US";
}

static u8 STEAM_THISCALL sutil_GetCurrentBatteryPower(void* self)
{
    (void)self;
    return 255u; /* AC power */
}

static u32 STEAM_THISCALL sutil_GetAppID(void* self)
{
    (void)self;
    steam32_ensure_appid_loaded();
    return g_steam_appid;
}

static const char* STEAM_THISCALL sutil_GetSteamUILanguage(void* self)
{
    (void)self;
    return "english";
}

static void* const g_vtable_utils[48] = {
    (void*)sutil_GetSecondsSinceAppActive,      /* 0 */
    (void*)sutil_GetSecondsSinceComputerActive, /* 1 */
    (void*)sutil_GetConnectedUniverse,          /* 2 */
    (void*)sutil_GetServerRealTime,             /* 3 */
    (void*)sutil_GetIPCountry,                  /* 4 */
    (void*)steam_vstub_zero_3,                  /* 5: GetImageSize(int, u32*, u32*) */
    (void*)steam_vstub_zero_3,                  /* 6: GetImageRGBA(int, u8*, int) */
    (void*)steam_vstub_zero_2,                  /* 7: GetCSERIPPort */
    (void*)sutil_GetCurrentBatteryPower,        /* 8 */
    (void*)sutil_GetAppID,                      /* 9 */
    (void*)steam_vstub_zero_1,                  /* 10: SetOverlayNotificationPosition(int) */
    (void*)steam_vstub_zero_3,                  /* 11: IsAPICallCompleted(u64, bool*) */
    (void*)steam_vstub_zero_2,                  /* 12: GetAPICallFailureReason(u64) */
    (void*)steam_vstub_zero_5,                  /* 13: GetAPICallResult(u64, void*, int, int, bool*) */
    (void*)steam_vstub_zero_0,                  /* 14: RunFrame() */
    (void*)steam_vstub_zero_0,                  /* 15: GetIPCCallCount() */
    (void*)steam_vstub_zero_1,                  /* 16: SetWarningMessageHook(fn) */
    (void*)steam_vstub_zero_0,                  /* 17: IsOverlayEnabled() -> false */
    (void*)steam_vstub_zero_0,                  /* 18: BOverlayNeedsPresent() */
    (void*)steam_vstub_zero_1,                  /* 19: CheckFileSignature(path) */
    (void*)steam_vstub_zero_5,                  /* 20: ShowGamepadTextInput */
    (void*)steam_vstub_zero_0,                  /* 21: GetEnteredGamepadTextLength() */
    (void*)steam_vstub_zero_2,                  /* 22: GetEnteredGamepadTextInput */
    (void*)sutil_GetSteamUILanguage,            /* 23: GetSteamUILanguage() */
    (void*)steam_vstub_zero_0,                  /* 24: IsSteamRunningInVR() */
    (void*)steam_vstub_zero_2,                  /* 25: SetOverlayNotificationInset(int, int) */
    (void*)steam_vstub_zero_0,                  /* 26: IsSteamInBigPictureMode() */
    (void*)steam_vstub_zero_0,                  /* 27: StartVRDashboard() */
    (void*)steam_vstub_zero_0,                  /* 28: IsVRHeadsetStreamingEnabled() */
    (void*)steam_vstub_zero_1,                  /* 29: SetVRHeadsetStreamingEnabled(bool) */
    (void*)steam_vstub_zero_0,                  /* 30: IsSteamChinaLauncher() */
    (void*)steam_vstub_zero_1,                  /* 31: InitFilterText */
    (void*)steam_vstub_zero_5,                  /* 32: FilterText */
    (void*)steam_vstub_zero_1,                  /* 33: GetIPv6ConnectivityState */
    (void*)steam_vstub_zero_0,                  /* 34: IsSteamRunningOnSteamDeck() */
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
};
static struct
{
    void* const* vtbl;
} g_obj_utils = {g_vtable_utils};

/* ------------------------------------------------------------------
 * ISteamApps (STEAMAPPS_INTERFACE_VERSION006..008)
 * ------------------------------------------------------------------ */

static steam_bool STEAM_THISCALL sa_BIsSubscribed(void* self)
{
    (void)self;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sa_BIsLowViolence(void* self)
{
    (void)self;
    return STEAM_FALSE;
}

static steam_bool STEAM_THISCALL sa_BIsCybercafe(void* self)
{
    (void)self;
    return STEAM_FALSE;
}

static steam_bool STEAM_THISCALL sa_BIsVACBanned(void* self)
{
    (void)self;
    return STEAM_FALSE;
}

static const char* STEAM_THISCALL sa_GetCurrentGameLanguage(void* self)
{
    (void)self;
    return "english";
}

static const char* STEAM_THISCALL sa_GetAvailableGameLanguages(void* self)
{
    (void)self;
    return "english";
}

static steam_bool STEAM_THISCALL sa_BIsSubscribedApp(void* self, u32 app_id)
{
    (void)self;
    steam32_ensure_appid_loaded();
    return (app_id == 0u || app_id == g_steam_appid) ? STEAM_TRUE : STEAM_FALSE;
}

static steam_bool STEAM_THISCALL sa_BIsDlcInstalled(void* self, u32 dlc_id)
{
    (void)self;
    (void)dlc_id;
    return STEAM_FALSE;
}

static u32 STEAM_THISCALL sa_GetEarliestPurchaseUnixTime(void* self, u32 app_id)
{
    (void)self;
    (void)app_id;
    return 1700000000u;
}

static u32 STEAM_THISCALL sa_GetAppInstallDir(void* self, u32 app_id, char* pchFolder, u32 cchFolderBufferSize)
{
    (void)self;
    (void)app_id;
    if (!pchFolder || cchFolderBufferSize < 4u)
        return 0u;
    steam32_copy_str(pchFolder, cchFolderBufferSize, "X:\\");
    return 3u;
}

static u64* STEAM_THISCALL sa_GetAppOwner_cpp(void* self, u64* out_id)
{
    (void)self;
    if (out_id)
        *out_id = DUET_STEAM_LOCAL_ID;
    return out_id;
}

static i32 STEAM_THISCALL sa_GetAppBuildId(void* self)
{
    (void)self;
    return 1;
}

static void* const g_vtable_apps[40] = {
    (void*)sa_BIsSubscribed,               /* 0: BIsSubscribed() */
    (void*)sa_BIsLowViolence,              /* 1: BIsLowViolence() */
    (void*)sa_BIsCybercafe,                /* 2: BIsCybercafe() */
    (void*)sa_BIsVACBanned,                /* 3: BIsVACBanned() */
    (void*)sa_GetCurrentGameLanguage,      /* 4: GetCurrentGameLanguage() */
    (void*)sa_GetAvailableGameLanguages,   /* 5: GetAvailableGameLanguages() */
    (void*)sa_BIsSubscribedApp,            /* 6: BIsSubscribedApp(u32) */
    (void*)sa_BIsDlcInstalled,             /* 7: BIsDlcInstalled(u32) */
    (void*)sa_GetEarliestPurchaseUnixTime, /* 8: GetEarliestPurchaseUnixTime(u32) */
    (void*)steam_vstub_zero_0,             /* 9: BIsSubscribedFromFreeWeekend() */
    (void*)steam_vstub_zero_0,             /* 10: GetDLCCount() */
    (void*)steam_vstub_zero_5,             /* 11: BGetDLCDataByIndex */
    (void*)steam_vstub_zero_1,             /* 12: InstallDLC(u32) */
    (void*)steam_vstub_zero_1,             /* 13: UninstallDLC(u32) */
    (void*)steam_vstub_zero_1,             /* 14: RequestAppProofOfPurchaseKey(u32) */
    (void*)steam_vstub_zero_2,             /* 15: GetCurrentBetaName(buf, cap) */
    (void*)steam_vstub_zero_1,             /* 16: MarkContentCorrupt(bool) */
    (void*)steam_vstub_zero_3,             /* 17: GetInstalledDepots */
    (void*)sa_GetAppInstallDir,            /* 18: GetAppInstallDir */
    (void*)sa_BIsSubscribedApp,            /* 19: BIsAppInstalled(u32) */
    (void*)sa_GetAppOwner_cpp,             /* 20: GetAppOwner() */
    (void*)steam_vstub_empty_str_1,        /* 21: GetLaunchQueryParam(key) */
    (void*)steam_vstub_zero_3,             /* 22: GetDlcDownloadProgress */
    (void*)sa_GetAppBuildId,               /* 23: GetAppBuildId() */
    (void*)steam_vstub_zero_0,             /* 24: RequestAllProofOfPurchaseKeys() */
    (void*)steam_vstub_zero_1,             /* 25: GetFileDetails(path) */
    (void*)steam_vstub_zero_2,             /* 26: GetLaunchCommandLine(buf, cap) */
    (void*)steam_vstub_zero_0,             /* 27: BIsSubscribedFromFamilySharing() */
    (void*)steam_vstub_zero_2,             /* 28: BIsTimedTrial */
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
};
static struct
{
    void* const* vtbl;
} g_obj_apps = {g_vtable_apps};

/* ------------------------------------------------------------------
 * ISteamUserStats (STEAMUSERSTATS_INTERFACE_VERSION011..013)
 * ------------------------------------------------------------------ */

static steam_bool STEAM_THISCALL sus_RequestCurrentStats(void* self)
{
    (void)self;
    steam32_ensure_appid_loaded();
    char spath[96];
    const u32 slen = DuetSteamBuildStatsPath(g_steam_appid, spath, (u32)sizeof(spath));
    if (slen == 0u)
        return STEAM_FALSE;
    const int h = duet_syscall2(20 /* SYS_FILE_OPEN */, (steam32_uarg_t)(unsigned long)spath, slen);
    if (h < 0)
        return STEAM_TRUE;
    u32 total = 0u;
    while (total < (u32)sizeof(g_stats_io_buf))
    {
        const int got =
            duet_syscall3(21 /* SYS_FILE_READ */, (unsigned)h, (steam32_uarg_t)(unsigned long)(g_stats_io_buf + total),
                          (u32)sizeof(g_stats_io_buf) - total);
        if (got <= 0)
            break;
        total += (u32)got;
    }
    (void)duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);
    if (total > 0u)
        (void)DuetSteamDecodeStats(g_stats_io_buf, total, g_stats, DUET_STEAM_MAX_STATS, g_achs, DUET_STEAM_MAX_ACHS);
    return STEAM_TRUE;
}

static struct SteamStatSlot* sus_find_stat(const char* name, int create)
{
    if (!name || name[0] == '\0')
        return STEAM_NULL;
    int free_idx = -1;
    for (u32 i = 0u; i < DUET_STEAM_MAX_STATS; ++i)
    {
        if (g_stats[i].in_use && steam32_streq(g_stats[i].name, name))
            return &g_stats[i];
        if (!g_stats[i].in_use && free_idx < 0)
            free_idx = (int)i;
    }
    if (!create || free_idx < 0)
        return STEAM_NULL;
    g_stats[free_idx].in_use = 1;
    g_stats[free_idx].is_float = 0;
    g_stats[free_idx].ival = 0;
    g_stats[free_idx].fval = 0.0f;
    steam32_copy_str(g_stats[free_idx].name, (u32)sizeof(g_stats[free_idx].name), name);
    return &g_stats[free_idx];
}

static struct SteamAchSlot* sus_find_ach(const char* name, int create)
{
    if (!name || name[0] == '\0')
        return STEAM_NULL;
    int free_idx = -1;
    for (u32 i = 0u; i < DUET_STEAM_MAX_ACHS; ++i)
    {
        if (g_achs[i].in_use && steam32_streq(g_achs[i].name, name))
            return &g_achs[i];
        if (!g_achs[i].in_use && free_idx < 0)
            free_idx = (int)i;
    }
    if (!create || free_idx < 0)
        return STEAM_NULL;
    g_achs[free_idx].in_use = 1;
    g_achs[free_idx].unlocked = STEAM_FALSE;
    g_achs[free_idx].unlock_time = 0u;
    steam32_copy_str(g_achs[free_idx].name, (u32)sizeof(g_achs[free_idx].name), name);
    return &g_achs[free_idx];
}

static steam_bool STEAM_THISCALL sus_GetStatInt32(void* self, const char* name, i32* pData)
{
    (void)self;
    if (!pData)
        return STEAM_FALSE;
    struct SteamStatSlot* s = sus_find_stat(name, 0);
    *pData = s ? s->ival : 0;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sus_GetStatFloat(void* self, const char* name, float* pData)
{
    (void)self;
    if (!pData)
        return STEAM_FALSE;
    struct SteamStatSlot* s = sus_find_stat(name, 0);
    *pData = s ? s->fval : 0.0f;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sus_SetStatInt32(void* self, const char* name, i32 nData)
{
    (void)self;
    struct SteamStatSlot* s = sus_find_stat(name, 1);
    if (!s)
        return STEAM_FALSE;
    s->is_float = 0;
    s->ival = nData;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sus_SetStatFloat(void* self, const char* name, float fData)
{
    (void)self;
    struct SteamStatSlot* s = sus_find_stat(name, 1);
    if (!s)
        return STEAM_FALSE;
    s->is_float = 1;
    s->fval = fData;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sus_UpdateAvgRateStat(void* self, const char* name, float count_this_session,
                                                       double session_len)
{
    (void)self;
    (void)name;
    (void)count_this_session;
    (void)session_len;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sus_GetAchievement(void* self, const char* name, steam_bool* pbAchieved)
{
    (void)self;
    if (!pbAchieved)
        return STEAM_FALSE;
    struct SteamAchSlot* a = sus_find_ach(name, 0);
    *pbAchieved = a ? a->unlocked : STEAM_FALSE;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sus_SetAchievement(void* self, const char* name)
{
    (void)self;
    struct SteamAchSlot* a = sus_find_ach(name, 1);
    if (!a)
        return STEAM_FALSE;
    a->unlocked = STEAM_TRUE;
    a->unlock_time = steam32_now_unix_sec();
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sus_ClearAchievement(void* self, const char* name)
{
    (void)self;
    struct SteamAchSlot* a = sus_find_ach(name, 1);
    if (!a)
        return STEAM_FALSE;
    a->unlocked = STEAM_FALSE;
    a->unlock_time = 0u;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sus_GetAchievementAndUnlockTime(void* self, const char* name, steam_bool* pbAchieved,
                                                                 u32* punTime)
{
    (void)self;
    struct SteamAchSlot* a = sus_find_ach(name, 0);
    if (pbAchieved)
        *pbAchieved = a ? a->unlocked : STEAM_FALSE;
    if (punTime)
        *punTime = a ? a->unlock_time : 0u;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sus_StoreStats(void* self)
{
    (void)self;
    steam32_ensure_appid_loaded();
    char spath[96];
    const u32 slen = DuetSteamBuildStatsPath(g_steam_appid, spath, (u32)sizeof(spath));
    if (slen == 0u)
        return STEAM_FALSE;
    const u32 blob_len = DuetSteamEncodeStats(g_stats, DUET_STEAM_MAX_STATS, g_achs, DUET_STEAM_MAX_ACHS,
                                              g_stats_io_buf, (u32)sizeof(g_stats_io_buf));
    if (blob_len == 0u)
        return STEAM_FALSE;
    return steam32_atomic_write_path(spath, slen, g_stats_io_buf, blob_len);
}

static void* const g_vtable_userstats[48] = {
    (void*)sus_RequestCurrentStats,         /* 0: RequestCurrentStats() */
    (void*)sus_GetStatInt32,                /* 1: GetStat(name, int32*) */
    (void*)sus_GetStatFloat,                /* 2: GetStat(name, float*) */
    (void*)sus_SetStatInt32,                /* 3: SetStat(name, int32) */
    (void*)sus_SetStatFloat,                /* 4: SetStat(name, float) */
    (void*)sus_UpdateAvgRateStat,           /* 5: UpdateAvgRateStat */
    (void*)sus_GetAchievement,              /* 6: GetAchievement */
    (void*)sus_SetAchievement,              /* 7: SetAchievement */
    (void*)sus_ClearAchievement,            /* 8: ClearAchievement */
    (void*)sus_GetAchievementAndUnlockTime, /* 9: GetAchievementAndUnlockTime */
    (void*)sus_StoreStats,                  /* 10: StoreStats() */
    (void*)steam_vstub_zero_1,              /* 11: GetAchievementIcon(name) */
    (void*)steam_vstub_zero_2,              /* 12: GetAchievementDisplayAttribute(name, key) */
    (void*)steam_vstub_zero_3,              /* 13: IndicateAchievementProgress */
    (void*)steam_vstub_zero_0,              /* 14: GetNumAchievements() */
    (void*)steam_vstub_empty_str_1,         /* 15: GetAchievementName(u32) */
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
};
static struct
{
    void* const* vtbl;
} g_obj_userstats = {g_vtable_userstats};

/* ------------------------------------------------------------------
 * ISteamRemoteStorage — real FAT32-backed `/disk/0/steam_cloud/`
 * ------------------------------------------------------------------ */

static steam_bool STEAM_THISCALL srs_FileWrite(void* self, const char* pchFile, const void* pvData, i32 cubData)
{
    (void)self;
    if (!pchFile || cubData < 0 || (cubData > 0 && !pvData))
        return STEAM_FALSE;
    steam32_ensure_appid_loaded();
    char kpath[224];
    u32 plen = DuetSteamSanitizeCloudPathForApp(g_steam_appid, pchFile, kpath, (u32)sizeof(kpath));
    if (plen == 0u)
        return STEAM_FALSE;
    if (!steam32_atomic_write_path(kpath, plen, pvData, (u32)cubData))
        return STEAM_FALSE;
    steam32_cloud_index_record(pchFile, cubData);
    return STEAM_TRUE;
}

static i32 STEAM_THISCALL srs_FileRead(void* self, const char* pchFile, void* pvData, i32 cubDataToRead)
{
    (void)self;
    if (!pchFile || !pvData || cubDataToRead <= 0)
        return 0;
    steam32_ensure_appid_loaded();
    char kpath[224];
    u32 plen = DuetSteamSanitizeCloudPathForApp(g_steam_appid, pchFile, kpath, (u32)sizeof(kpath));
    if (plen == 0u)
        return 0;
    int h = duet_syscall2(20 /* SYS_FILE_OPEN */, (steam32_uarg_t)(unsigned long)kpath, plen);
    if (h < 0)
        return 0;
    u8* dst = (u8*)pvData;
    i32 total = 0;
    while (total < cubDataToRead)
    {
        int got = duet_syscall3(21 /* SYS_FILE_READ */, (unsigned)h, (steam32_uarg_t)(unsigned long)(dst + total),
                                (unsigned)(cubDataToRead - total));
        if (got <= 0)
            break;
        total += got;
    }
    (void)duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);
    return total;
}

static steam_bool STEAM_THISCALL srs_FileForget(void* self, const char* pchFile)
{
    (void)self;
    steam32_cloud_index_remove(pchFile);
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL srs_FileDelete(void* self, const char* pchFile)
{
    (void)self;
    steam32_ensure_appid_loaded();
    char kpath[224];
    u32 plen = DuetSteamSanitizeCloudPathForApp(g_steam_appid, pchFile, kpath, (u32)sizeof(kpath));
    if (plen == 0u)
        return STEAM_FALSE;
    int rc = duet_syscall2(143 /* SYS_FILE_UNLINK */, (steam32_uarg_t)(unsigned long)kpath, plen);
    steam32_cloud_index_remove(pchFile);
    return rc == 0 ? STEAM_TRUE : STEAM_FALSE;
}

static steam_bool STEAM_THISCALL srs_FileExists(void* self, const char* pchFile)
{
    (void)self;
    steam32_ensure_appid_loaded();
    char kpath[224];
    u32 plen = DuetSteamSanitizeCloudPathForApp(g_steam_appid, pchFile, kpath, (u32)sizeof(kpath));
    if (plen == 0u)
        return STEAM_FALSE;
    u8 info[56];
    for (u32 i = 0u; i < (u32)sizeof(info); ++i)
        info[i] = 0u;
    int rc = duet_syscall4(151 /* SYS_FILE_QUERY_ATTRIBUTES */, (steam32_uarg_t)(unsigned long)kpath, plen,
                           (steam32_uarg_t)(unsigned long)info, (unsigned)sizeof(info));
    return rc == 0 ? STEAM_TRUE : STEAM_FALSE;
}

static i32 STEAM_THISCALL srs_GetFileSize(void* self, const char* pchFile)
{
    (void)self;
    steam32_ensure_appid_loaded();
    char kpath[224];
    u32 plen = DuetSteamSanitizeCloudPathForApp(g_steam_appid, pchFile, kpath, (u32)sizeof(kpath));
    if (plen == 0u)
        return 0;
    int h = duet_syscall2(20 /* SYS_FILE_OPEN */, (steam32_uarg_t)(unsigned long)kpath, plen);
    if (h < 0)
        return 0;
    u64 sz = 0ULL;
    int rc = duet_syscall2(24 /* SYS_FILE_FSTAT */, (unsigned)h, (steam32_uarg_t)(unsigned long)&sz);
    (void)duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)h);
    if (rc != 0 || sz > 0x7FFFFFFFULL)
        return 0;
    return (i32)sz;
}

static i64 STEAM_THISCALL srs_GetFileTimestamp(void* self, const char* pchFile)
{
    (void)self;
    return srs_FileExists(STEAM_NULL, pchFile) ? (i64)steam32_now_unix_sec() : 0LL;
}

static i32 STEAM_THISCALL srs_GetFileCount(void* self)
{
    (void)self;
    i32 n = 0;
    for (u32 i = 0u; i < DUET_STEAM_MAX_CLOUD_INDEX; ++i)
    {
        if (g_cloud_index[i].in_use)
            ++n;
    }
    return n;
}

static const char* STEAM_THISCALL srs_GetFileNameAndSize(void* self, i32 iFile, i32* pnFileSizeInBytes)
{
    (void)self;
    i32 seen = 0;
    for (u32 i = 0u; i < DUET_STEAM_MAX_CLOUD_INDEX; ++i)
    {
        if (!g_cloud_index[i].in_use)
            continue;
        if (seen == iFile)
        {
            if (pnFileSizeInBytes)
                *pnFileSizeInBytes = g_cloud_index[i].size;
            return g_cloud_index[i].rel_name;
        }
        ++seen;
    }
    if (pnFileSizeInBytes)
        *pnFileSizeInBytes = 0;
    return "";
}

static steam_bool STEAM_THISCALL srs_GetQuota(void* self, u64* pnTotalBytes, u64* puAvailableBytes)
{
    (void)self;
    if (pnTotalBytes)
        *pnTotalBytes = 100ULL * 1024ULL * 1024ULL;
    if (puAvailableBytes)
        *puAvailableBytes = 99ULL * 1024ULL * 1024ULL;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL srs_IsCloudEnabled(void* self)
{
    (void)self;
    return STEAM_TRUE;
}

static void* const g_vtable_remote_storage[48] = {
    (void*)srs_FileWrite,          /* 0: FileWrite */
    (void*)srs_FileRead,           /* 1: FileRead */
    (void*)steam_vstub_zero_3,     /* 2: FileWriteAsync */
    (void*)steam_vstub_zero_3,     /* 3: FileReadAsync */
    (void*)steam_vstub_zero_4,     /* 4: FileReadAsyncComplete */
    (void*)srs_FileForget,         /* 5: FileForget */
    (void*)srs_FileDelete,         /* 6: FileDelete */
    (void*)steam_vstub_zero_1,     /* 7: FileShare */
    (void*)steam_vstub_zero_2,     /* 8: SetSyncPlatforms */
    (void*)steam_vstub_zero_1,     /* 9: FileWriteStreamOpen */
    (void*)steam_vstub_zero_4,     /* 10: FileWriteStreamWriteChunk */
    (void*)steam_vstub_zero_2,     /* 11: FileWriteStreamClose */
    (void*)steam_vstub_zero_2,     /* 12: FileWriteStreamCancel */
    (void*)srs_FileExists,         /* 13: FileExists */
    (void*)srs_FileExists,         /* 14: FilePersisted */
    (void*)srs_GetFileSize,        /* 15: GetFileSize */
    (void*)srs_GetFileTimestamp,   /* 16: GetFileTimestamp */
    (void*)steam_vstub_zero_1,     /* 17: GetSyncPlatforms */
    (void*)srs_GetFileCount,       /* 18: GetFileCount */
    (void*)srs_GetFileNameAndSize, /* 19: GetFileNameAndSize */
    (void*)srs_GetQuota,           /* 20: GetQuota */
    (void*)srs_IsCloudEnabled,     /* 21: IsCloudEnabledForAccount */
    (void*)srs_IsCloudEnabled,     /* 22: IsCloudEnabledForApp */
    (void*)steam_vstub_zero_1,     /* 23: SetCloudEnabledForApp */
    (void*)steam_vstub_zero_0,     (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,     (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,     (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,     (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,     (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,     (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
};
static struct
{
    void* const* vtbl;
} g_obj_remote_storage = {g_vtable_remote_storage};

/* ------------------------------------------------------------------
 * ISteamInput / ISteamController
 * ------------------------------------------------------------------ */

static steam_bool STEAM_THISCALL sinput_Init(void* self, steam_bool bExplicitlyCallRunFrame)
{
    (void)self;
    (void)bExplicitlyCallRunFrame;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sinput_Shutdown(void* self)
{
    (void)self;
    return STEAM_TRUE;
}

static steam_bool STEAM_THISCALL sctrl_Init(void* self)
{
    (void)self;
    return STEAM_TRUE;
}

static void* const g_vtable_input[64] = {
    (void*)sinput_Init,        /* 0: Init(bool) */
    (void*)sinput_Shutdown,    /* 1: Shutdown() */
    (void*)steam_vstub_zero_1, /* 2: SetInputActionManifestFilePath(path) */
    (void*)steam_vstub_zero_1, /* 3: RunFrame(bool) */
    (void*)steam_vstub_zero_2, /* 4: BWaitForData */
    (void*)steam_vstub_zero_0, /* 5: BNewDataAvailable() */
    (void*)steam_vstub_zero_1, /* 6: GetConnectedControllers(handlesOut) */
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
};
static struct
{
    void* const* vtbl;
} g_obj_input = {g_vtable_input};

static void* const g_vtable_controller[48] = {
    (void*)sctrl_Init,         /* 0: Init() */
    (void*)sinput_Shutdown,    /* 1: Shutdown() */
    (void*)steam_vstub_zero_0, /* 2: RunFrame() */
    (void*)steam_vstub_zero_1, /* 3: GetConnectedControllers(handlesOut) */
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
};
static struct
{
    void* const* vtbl;
} g_obj_controller = {g_vtable_controller};

/* ------------------------------------------------------------------
 * Generic offline vtable singletons
 * ------------------------------------------------------------------ */

static void* const g_vtable_generic[64] = {
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0, (void*)steam_vstub_zero_0,
};

static struct
{
    void* const* vtbl;
} g_obj_matchmaking = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_matchmaking_servers = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_networking = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_screenshots = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_http = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_ugc = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_inventory = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_net_sockets = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_net_utils = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_gameserver = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_gameserver_stats = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_music = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_video = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_html_surface = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_parties = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_parental = {g_vtable_generic};
static struct
{
    void* const* vtbl;
} g_obj_remote_play = {g_vtable_generic};

/* ------------------------------------------------------------------
 * ISteamClient (SteamClient007..021)
 * ------------------------------------------------------------------ */

static i32 STEAM_THISCALL sc_CreateSteamPipe(void* self)
{
    (void)self;
    return 1;
}

static steam_bool STEAM_THISCALL sc_BReleaseSteamPipe(void* self, i32 pipe)
{
    (void)self;
    (void)pipe;
    return STEAM_TRUE;
}

static i32 STEAM_THISCALL sc_ConnectToGlobalUser(void* self, i32 pipe)
{
    (void)self;
    (void)pipe;
    return 1;
}

static i32 STEAM_THISCALL sc_CreateLocalUser(void* self, i32* pipe, i32 account_type)
{
    (void)self;
    (void)account_type;
    if (pipe)
        *pipe = 1;
    return 1;
}

static void STEAM_THISCALL sc_ReleaseUser(void* self, i32 pipe, i32 user)
{
    (void)self;
    (void)pipe;
    (void)user;
}

static void* STEAM_THISCALL sc_GetISteamUser(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_user;
}

static void* STEAM_THISCALL sc_GetISteamGameServer(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_gameserver;
}

static void* STEAM_THISCALL sc_GetISteamFriends(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_friends;
}

static void* STEAM_THISCALL sc_GetISteamUtils(void* self, i32 p, const char* ver)
{
    (void)self;
    (void)p;
    (void)ver;
    return &g_obj_utils;
}

static void* STEAM_THISCALL sc_GetISteamMatchmaking(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_matchmaking;
}

static void* STEAM_THISCALL sc_GetISteamMatchmakingServers(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_matchmaking_servers;
}

static void* STEAM_THISCALL sc_GetISteamGenericInterface(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    return steam32_lookup_interface(ver);
}

static void* STEAM_THISCALL sc_GetISteamUserStats(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_userstats;
}

static void* STEAM_THISCALL sc_GetISteamGameServerStats(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_gameserver_stats;
}

static void* STEAM_THISCALL sc_GetISteamApps(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_apps;
}

static void* STEAM_THISCALL sc_GetISteamNetworking(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_networking;
}

static void* STEAM_THISCALL sc_GetISteamRemoteStorage(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_remote_storage;
}

static void* STEAM_THISCALL sc_GetISteamScreenshots(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_screenshots;
}

static void* STEAM_THISCALL sc_GetISteamHTTP(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_http;
}

static void* STEAM_THISCALL sc_GetISteamController(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_controller;
}

static void* STEAM_THISCALL sc_GetISteamUGC(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_ugc;
}

static void* STEAM_THISCALL sc_GetISteamMusic(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_music;
}

static void* STEAM_THISCALL sc_GetISteamHTMLSurface(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_html_surface;
}

static void* STEAM_THISCALL sc_GetISteamInventory(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_inventory;
}

static void* STEAM_THISCALL sc_GetISteamVideo(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_video;
}

static void* STEAM_THISCALL sc_GetISteamParentalSettings(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_parental;
}

static void* STEAM_THISCALL sc_GetISteamInput(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_input;
}

static void* STEAM_THISCALL sc_GetISteamParties(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_parties;
}

static void* STEAM_THISCALL sc_GetISteamRemotePlay(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_remote_play;
}

static steam_bool STEAM_THISCALL sc_BShutdownIfAllPipesClosed(void* self)
{
    (void)self;
    return STEAM_TRUE;
}

static void* const g_vtable_client[48] = {
    (void*)sc_CreateSteamPipe,             /* 0 */
    (void*)sc_BReleaseSteamPipe,           /* 1 */
    (void*)sc_ConnectToGlobalUser,         /* 2 */
    (void*)sc_CreateLocalUser,             /* 3 */
    (void*)sc_ReleaseUser,                 /* 4 */
    (void*)sc_GetISteamUser,               /* 5 */
    (void*)sc_GetISteamGameServer,         /* 6 */
    (void*)steam_vstub_zero_2,             /* 7: SetLocalIPBinding */
    (void*)sc_GetISteamFriends,            /* 8 */
    (void*)sc_GetISteamUtils,              /* 9 */
    (void*)sc_GetISteamMatchmaking,        /* 10 */
    (void*)sc_GetISteamMatchmakingServers, /* 11 */
    (void*)sc_GetISteamGenericInterface,   /* 12 */
    (void*)sc_GetISteamUserStats,          /* 13 */
    (void*)sc_GetISteamGameServerStats,    /* 14 */
    (void*)sc_GetISteamApps,               /* 15 */
    (void*)sc_GetISteamNetworking,         /* 16 */
    (void*)sc_GetISteamRemoteStorage,      /* 17 */
    (void*)sc_GetISteamScreenshots,        /* 18 */
    (void*)steam_vstub_zero_3,             /* 19: GetISteamGameSearch */
    (void*)steam_vstub_zero_0,             /* 20: RunFrame() */
    (void*)steam_vstub_zero_0,             /* 21: GetIPCCallCount() */
    (void*)steam_vstub_zero_1,             /* 22: SetWarningMessageHook(fn) */
    (void*)sc_BShutdownIfAllPipesClosed,   /* 23 */
    (void*)sc_GetISteamHTTP,               /* 24 */
    (void*)steam_vstub_zero_3,             /* 25: DEPRECATED_GetISteamUnifiedMessages */
    (void*)sc_GetISteamController,         /* 26 */
    (void*)sc_GetISteamUGC,                /* 27 */
    (void*)sc_GetISteamApps,               /* 28: GetISteamAppList */
    (void*)sc_GetISteamMusic,              /* 29 */
    (void*)sc_GetISteamMusic,              /* 30: GetISteamMusicRemote */
    (void*)sc_GetISteamHTMLSurface,        /* 31 */
    (void*)steam_vstub_zero_1,             /* 32: DEPRECATED_Set_SteamAPI_CPostAPIResultInProcess */
    (void*)steam_vstub_zero_1,             /* 33: DEPRECATED_Remove_SteamAPI_CPostAPIResultInProcess */
    (void*)steam_vstub_zero_1,             /* 34: Set_SteamAPI_CCheckCallbackRegisteredInProcess */
    (void*)sc_GetISteamInventory,          /* 35 */
    (void*)sc_GetISteamVideo,              /* 36 */
    (void*)sc_GetISteamParentalSettings,   /* 37 */
    (void*)sc_GetISteamInput,              /* 38 */
    (void*)sc_GetISteamParties,            /* 39 */
    (void*)sc_GetISteamRemotePlay,         /* 40 */
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
    (void*)steam_vstub_zero_0,
};
static struct
{
    void* const* vtbl;
} g_obj_client = {g_vtable_client};

static void* steam32_lookup_interface(const char* ver)
{
    if (!ver)
        return &g_obj_client;
    if (steam32_startswith(ver, "SteamClient"))
        return &g_obj_client;
    if (steam32_startswith(ver, "SteamUser"))
        return &g_obj_user;
    if (steam32_startswith(ver, "SteamFriends"))
        return &g_obj_friends;
    if (steam32_startswith(ver, "SteamUtils"))
        return &g_obj_utils;
    if (steam32_startswith(ver, "SteamMatchMakingServers"))
        return &g_obj_matchmaking_servers;
    if (steam32_startswith(ver, "SteamMatchMaking"))
        return &g_obj_matchmaking;
    if (steam32_startswith(ver, "STEAMUSERSTATS_INTERFACE_VERSION"))
        return &g_obj_userstats;
    if (steam32_startswith(ver, "STEAMAPPS_INTERFACE_VERSION"))
        return &g_obj_apps;
    if (steam32_startswith(ver, "SteamNetworkingSockets"))
        return &g_obj_net_sockets;
    if (steam32_startswith(ver, "SteamNetworkingUtils"))
        return &g_obj_net_utils;
    if (steam32_startswith(ver, "SteamNetworking"))
        return &g_obj_networking;
    if (steam32_startswith(ver, "STEAMREMOTESTORAGE_INTERFACE_VERSION"))
        return &g_obj_remote_storage;
    if (steam32_startswith(ver, "STEAMSCREENSHOTS_INTERFACE_VERSION"))
        return &g_obj_screenshots;
    if (steam32_startswith(ver, "STEAMHTTP_INTERFACE_VERSION"))
        return &g_obj_http;
    if (steam32_startswith(ver, "SteamController"))
        return &g_obj_controller;
    if (steam32_startswith(ver, "STEAMUGC_INTERFACE_VERSION"))
        return &g_obj_ugc;
    if (steam32_startswith(ver, "SteamInput"))
        return &g_obj_input;
    if (steam32_startswith(ver, "STEAMINVENTORY_INTERFACE_VERSION"))
        return &g_obj_inventory;
    if (steam32_startswith(ver, "SteamGameServerStats"))
        return &g_obj_gameserver_stats;
    if (steam32_startswith(ver, "SteamGameServer"))
        return &g_obj_gameserver;
    if (steam32_startswith(ver, "STEAMMUSIC_INTERFACE_VERSION"))
        return &g_obj_music;
    if (steam32_startswith(ver, "STEAMVIDEO_INTERFACE_VERSION"))
        return &g_obj_video;
    if (steam32_startswith(ver, "STEAMHTMLSURFACE_INTERFACE_VERSION"))
        return &g_obj_html_surface;
    if (steam32_startswith(ver, "SteamParties"))
        return &g_obj_parties;
    if (steam32_startswith(ver, "STEAMPARENTALSETTINGS_INTERFACE_VERSION"))
        return &g_obj_parental;
    if (steam32_startswith(ver, "STEAMREMOTEPLAY_INTERFACE_VERSION"))
        return &g_obj_remote_play;
    return &g_obj_client;
}

/* ------------------------------------------------------------------
 * Public C Lifecycle & Callback Exports (__cdecl)
 * ------------------------------------------------------------------ */

__declspec(dllexport) steam_bool SteamAPI_Init(void)
{
    steam32_ensure_appid_loaded();
    if (!g_steam_initialized)
    {
        g_steam_initialized = 1;
        g_steam_init_sec = steam32_now_unix_sec();
        ++g_steam_init_counter;
        (void)duet_syscall1(46 /* SYS_DEBUG_PRINT */,
                            (unsigned)(unsigned long)"[steam_api] SteamAPI_Init offline ready");
    }
    return STEAM_TRUE;
}

__declspec(dllexport) steam_bool SteamAPI_InitSafe(void)
{
    return SteamAPI_Init();
}

__declspec(dllexport) i32 SteamAPI_InitFlat(char* pOutErrMsg)
{
    if (pOutErrMsg)
        pOutErrMsg[0] = '\0';
    (void)SteamAPI_Init();
    return 0; /* k_ESteamAPIInitResult_OK */
}

__declspec(dllexport) void SteamAPI_Shutdown(void)
{
    g_steam_initialized = 0;
}

__declspec(dllexport) void SteamAPI_RunCallbacks(void) {}

__declspec(dllexport) steam_bool SteamAPI_RestartAppIfNecessary(u32 unOwnAppID)
{
    if (unOwnAppID != 0u && g_steam_appid == 0u)
        g_steam_appid = unOwnAppID;
    return STEAM_FALSE;
}

__declspec(dllexport) steam_bool SteamAPI_IsSteamRunning(void)
{
    return STEAM_TRUE;
}

__declspec(dllexport) i32 SteamAPI_GetHSteamUser(void)
{
    return 1;
}

__declspec(dllexport) i32 SteamAPI_GetHSteamPipe(void)
{
    return 1;
}

__declspec(dllexport) const char* SteamAPI_GetSteamInstallPath(void)
{
    return "X:\\Steam";
}

__declspec(dllexport) void SteamAPI_ReleaseCurrentThreadMemory(void) {}

__declspec(dllexport) void SteamAPI_SetTryCatchCallbacks(steam_bool bTryCatchCallbacks)
{
    (void)bTryCatchCallbacks;
}

__declspec(dllexport) void SteamAPI_SetBreakpadAppID(u32 unAppID)
{
    if (unAppID != 0u)
        g_steam_appid = unAppID;
}

__declspec(dllexport) void SteamAPI_UseBreakpadCrashHandler(const char* pchVersion, const char* pchDate,
                                                            const char* pchTime, steam_bool bFullMemoryDumps,
                                                            void* pvContext, void* m_pfnPreMinidumpCallback)
{
    (void)pchVersion;
    (void)pchDate;
    (void)pchTime;
    (void)bFullMemoryDumps;
    (void)pvContext;
    (void)m_pfnPreMinidumpCallback;
}

__declspec(dllexport) void SteamAPI_SetMiniDumpComment(const char* pchMsg)
{
    (void)pchMsg;
}

__declspec(dllexport) void SteamAPI_WriteMiniDump(u32 uStructuredExceptionCode, void* pvExceptionInfo, u32 uBuildID)
{
    (void)uStructuredExceptionCode;
    (void)pvExceptionInfo;
    (void)uBuildID;
}

__declspec(dllexport) void SteamAPI_RegisterCallback(void* pCallback, i32 iCallback)
{
    if (!pCallback)
        return;
    for (u32 i = 0u; i < DUET_STEAM_MAX_CALLBACKS; ++i)
    {
        if (!g_callbacks[i].in_use)
        {
            g_callbacks[i].in_use = 1;
            g_callbacks[i].callback_obj = pCallback;
            g_callbacks[i].callback_id = iCallback;
            return;
        }
    }
}

__declspec(dllexport) void SteamAPI_UnregisterCallback(void* pCallback)
{
    for (u32 i = 0u; i < DUET_STEAM_MAX_CALLBACKS; ++i)
    {
        if (g_callbacks[i].in_use && g_callbacks[i].callback_obj == pCallback)
            g_callbacks[i].in_use = 0;
    }
}

__declspec(dllexport) void SteamAPI_RegisterCallResult(void* pCallback, u64 hAPICall)
{
    (void)pCallback;
    (void)hAPICall;
}

__declspec(dllexport) void SteamAPI_UnregisterCallResult(void* pCallback, u64 hAPICall)
{
    (void)pCallback;
    (void)hAPICall;
}

__declspec(dllexport) void SteamAPI_ManualDispatch_Init(void) {}

__declspec(dllexport) void SteamAPI_ManualDispatch_RunFrame(i32 hSteamPipe)
{
    (void)hSteamPipe;
}

__declspec(dllexport) steam_bool SteamAPI_ManualDispatch_GetNextCallback(i32 hSteamPipe, void* pCallbackMsg)
{
    (void)hSteamPipe;
    (void)pCallbackMsg;
    return STEAM_FALSE;
}

__declspec(dllexport) void SteamAPI_ManualDispatch_FreeLastCallback(i32 hSteamPipe)
{
    (void)hSteamPipe;
}

__declspec(dllexport) steam_bool SteamAPI_ManualDispatch_GetAPICallResult(i32 hSteamPipe, u64 hSteamAPICall,
                                                                          void* pCallback, i32 cubCallback,
                                                                          i32 iCallbackExpected, steam_bool* pbFailed)
{
    (void)hSteamPipe;
    (void)hSteamAPICall;
    (void)pCallback;
    (void)cubCallback;
    (void)iCallbackExpected;
    if (pbFailed)
        *pbFailed = STEAM_FALSE;
    return STEAM_FALSE;
}

/* ------------------------------------------------------------------
 * SteamInternal_* & GameServer lifecycle exports
 * ------------------------------------------------------------------ */

/* Public Steamworks SDK i386 context-init block layout:
 *   [0] void (*pFn)(void* pCtx)   (32-bit pointer)
 *   [1] uintptr_t counter         (32-bit counter)
 *   [2..] CSteamAPIContext payload */
__declspec(dllexport) void* SteamInternal_ContextInit(void* pContextInitData)
{
    if (!pContextInitData)
        return STEAM_NULL;
    u32* hdr = (u32*)pContextInitData;
    void* ctx = (void*)(hdr + 2);
    if (hdr[1] != g_steam_init_counter)
    {
        hdr[1] = g_steam_init_counter;
        if (hdr[0] != 0u)
        {
            void (*init_fn)(void*) = (void (*)(void*))(unsigned long)hdr[0];
            init_fn(ctx);
        }
    }
    return ctx;
}

__declspec(dllexport) void* SteamInternal_CreateInterface(const char* ver)
{
    return steam32_lookup_interface(ver);
}

__declspec(dllexport) void* SteamInternal_FindOrCreateUserInterface(i32 hSteamUser, const char* pszVersion)
{
    (void)hSteamUser;
    return steam32_lookup_interface(pszVersion);
}

__declspec(dllexport) void* SteamInternal_FindOrCreateGameServerInterface(i32 hSteamUser, const char* pszVersion)
{
    (void)hSteamUser;
    return steam32_lookup_interface(pszVersion);
}

__declspec(dllexport) i32 SteamInternal_SteamAPI_Init(const char* pszInternalCheckInterfaceVersions, char* pOutErrMsg)
{
    (void)pszInternalCheckInterfaceVersions;
    return SteamAPI_InitFlat(pOutErrMsg);
}

__declspec(dllexport) steam_bool SteamInternal_GameServer_Init(u32 unIP, u16 usPort, u16 usGamePort, u16 usQueryPort,
                                                               i32 eServerMode, const char* pchVersionString)
{
    (void)unIP;
    (void)usPort;
    (void)usGamePort;
    (void)usQueryPort;
    (void)eServerMode;
    (void)pchVersionString;
    return SteamAPI_Init();
}

__declspec(dllexport) i32 SteamInternal_GameServer_Init_V2(u32 unIP, u16 usGamePort, u16 usQueryPort, i32 eServerMode,
                                                           const char* pchVersionString,
                                                           const char* pszInternalCheckInterfaceVersions,
                                                           char* pOutErrMsg)
{
    (void)unIP;
    (void)usGamePort;
    (void)usQueryPort;
    (void)eServerMode;
    (void)pchVersionString;
    (void)pszInternalCheckInterfaceVersions;
    return SteamAPI_InitFlat(pOutErrMsg);
}

__declspec(dllexport) steam_bool SteamGameServer_Init(u32 unIP, u16 usSteamPort, u16 usGamePort, u16 usQueryPort,
                                                      i32 eServerMode, const char* pchVersionString)
{
    return SteamInternal_GameServer_Init(unIP, usSteamPort, usGamePort, usQueryPort, eServerMode, pchVersionString);
}

__declspec(dllexport) void SteamGameServer_Shutdown(void) {}

__declspec(dllexport) void SteamGameServer_RunCallbacks(void) {}

__declspec(dllexport) steam_bool SteamGameServer_BSecure(void)
{
    return STEAM_FALSE;
}

__declspec(dllexport) u64 SteamGameServer_GetSteamID(void)
{
    return DUET_STEAM_LOCAL_ID;
}

__declspec(dllexport) i32 SteamGameServer_GetHSteamPipe(void)
{
    return 1;
}

__declspec(dllexport) i32 SteamGameServer_GetHSteamUser(void)
{
    return 1;
}

/* ------------------------------------------------------------------
 * Global Interface Accessors
 * ------------------------------------------------------------------ */

__declspec(dllexport) void* SteamClient(void)
{
    return &g_obj_client;
}
__declspec(dllexport) void* SteamUser(void)
{
    return &g_obj_user;
}
__declspec(dllexport) void* SteamFriends(void)
{
    return &g_obj_friends;
}
__declspec(dllexport) void* SteamUtils(void)
{
    return &g_obj_utils;
}
__declspec(dllexport) void* SteamMatchmaking(void)
{
    return &g_obj_matchmaking;
}
__declspec(dllexport) void* SteamMatchmakingServers(void)
{
    return &g_obj_matchmaking_servers;
}
__declspec(dllexport) void* SteamUserStats(void)
{
    return &g_obj_userstats;
}
__declspec(dllexport) void* SteamApps(void)
{
    return &g_obj_apps;
}
__declspec(dllexport) void* SteamNetworking(void)
{
    return &g_obj_networking;
}
__declspec(dllexport) void* SteamRemoteStorage(void)
{
    return &g_obj_remote_storage;
}
__declspec(dllexport) void* SteamScreenshots(void)
{
    return &g_obj_screenshots;
}
__declspec(dllexport) void* SteamHTTP(void)
{
    return &g_obj_http;
}
__declspec(dllexport) void* SteamController(void)
{
    return &g_obj_controller;
}
__declspec(dllexport) void* SteamUGC(void)
{
    return &g_obj_ugc;
}
__declspec(dllexport) void* SteamInput(void)
{
    return &g_obj_input;
}
__declspec(dllexport) void* SteamInventory(void)
{
    return &g_obj_inventory;
}
__declspec(dllexport) void* SteamNetworkingSockets(void)
{
    return &g_obj_net_sockets;
}
__declspec(dllexport) void* SteamNetworkingUtils(void)
{
    return &g_obj_net_utils;
}
__declspec(dllexport) void* SteamGameServer(void)
{
    return &g_obj_gameserver;
}
__declspec(dllexport) void* SteamGameServerUtils(void)
{
    return &g_obj_utils;
}
__declspec(dllexport) void* SteamGameServerNetworking(void)
{
    return &g_obj_networking;
}
__declspec(dllexport) void* SteamGameServerStats(void)
{
    return &g_obj_gameserver_stats;
}
__declspec(dllexport) void* SteamGameServerHTTP(void)
{
    return &g_obj_http;
}
__declspec(dllexport) void* SteamGameServerInventory(void)
{
    return &g_obj_inventory;
}
__declspec(dllexport) void* SteamGameServerUGC(void)
{
    return &g_obj_ugc;
}
__declspec(dllexport) void* SteamGameServerApps(void)
{
    return &g_obj_apps;
}
__declspec(dllexport) void* SteamMusic(void)
{
    return &g_obj_music;
}
__declspec(dllexport) void* SteamVideo(void)
{
    return &g_obj_video;
}
__declspec(dllexport) void* SteamHTMLSurface(void)
{
    return &g_obj_html_surface;
}
__declspec(dllexport) void* SteamParties(void)
{
    return &g_obj_parties;
}
__declspec(dllexport) void* SteamParentalSettings(void)
{
    return &g_obj_parental;
}
__declspec(dllexport) void* SteamRemotePlay(void)
{
    return &g_obj_remote_play;
}

/* ------------------------------------------------------------------
 * Common SteamAPI_ISteam* Flat C Exports (__cdecl)
 * ------------------------------------------------------------------ */

__declspec(dllexport) steam_bool SteamAPI_ISteamUser_BLoggedOn(void* self)
{
    return su_BLoggedOn(self);
}
__declspec(dllexport) u64 SteamAPI_ISteamUser_GetSteamID(void* self)
{
    (void)self;
    return DUET_STEAM_LOCAL_ID;
}
__declspec(dllexport) i32 SteamAPI_ISteamUser_GetHSteamUser(void* self)
{
    return su_GetHSteamUser(self);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamUser_GetUserDataFolder(void* self, char* buf, i32 cap)
{
    return su_GetUserDataFolder(self, buf, cap);
}

__declspec(dllexport) const char* SteamAPI_ISteamFriends_GetPersonaName(void* self)
{
    return sf_GetPersonaName(self);
}
__declspec(dllexport) i32 SteamAPI_ISteamFriends_GetPersonaState(void* self)
{
    return sf_GetPersonaState(self);
}
__declspec(dllexport) i32 SteamAPI_ISteamFriends_GetFriendCount(void* self, i32 flags)
{
    return sf_GetFriendCount(self, flags);
}

__declspec(dllexport) u32 SteamAPI_ISteamUtils_GetAppID(void* self)
{
    return sutil_GetAppID(self);
}
__declspec(dllexport) const char* SteamAPI_ISteamUtils_GetIPCountry(void* self)
{
    return sutil_GetIPCountry(self);
}
__declspec(dllexport) u32 SteamAPI_ISteamUtils_GetServerRealTime(void* self)
{
    return sutil_GetServerRealTime(self);
}
__declspec(dllexport) u32 SteamAPI_ISteamUtils_GetSecondsSinceAppActive(void* self)
{
    return sutil_GetSecondsSinceAppActive(self);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamUtils_IsOverlayEnabled(void* self)
{
    (void)self;
    return STEAM_FALSE;
}
__declspec(dllexport) u8 SteamAPI_ISteamUtils_GetCurrentBatteryPower(void* self)
{
    return sutil_GetCurrentBatteryPower(self);
}
__declspec(dllexport) const char* SteamAPI_ISteamUtils_GetSteamUILanguage(void* self)
{
    return sutil_GetSteamUILanguage(self);
}

__declspec(dllexport) steam_bool SteamAPI_ISteamApps_BIsSubscribed(void* self)
{
    return sa_BIsSubscribed(self);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamApps_BIsLowViolence(void* self)
{
    return sa_BIsLowViolence(self);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamApps_BIsCybercafe(void* self)
{
    return sa_BIsCybercafe(self);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamApps_BIsVACBanned(void* self)
{
    return sa_BIsVACBanned(self);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamApps_BIsSubscribedApp(void* self, u32 app_id)
{
    return sa_BIsSubscribedApp(self, app_id);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamApps_BIsDlcInstalled(void* self, u32 dlc_id)
{
    return sa_BIsDlcInstalled(self, dlc_id);
}
__declspec(dllexport) const char* SteamAPI_ISteamApps_GetCurrentGameLanguage(void* self)
{
    return sa_GetCurrentGameLanguage(self);
}
__declspec(dllexport) const char* SteamAPI_ISteamApps_GetAvailableGameLanguages(void* self)
{
    return sa_GetAvailableGameLanguages(self);
}
__declspec(dllexport) u64 SteamAPI_ISteamApps_GetAppOwner(void* self)
{
    (void)self;
    return DUET_STEAM_LOCAL_ID;
}
__declspec(dllexport) i32 SteamAPI_ISteamApps_GetAppBuildId(void* self)
{
    return sa_GetAppBuildId(self);
}
__declspec(dllexport) u32 SteamAPI_ISteamApps_GetAppInstallDir(void* self, u32 app_id, char* buf, u32 cap)
{
    return sa_GetAppInstallDir(self, app_id, buf, cap);
}

__declspec(dllexport) steam_bool SteamAPI_ISteamUserStats_RequestCurrentStats(void* self)
{
    return sus_RequestCurrentStats(self);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamUserStats_GetStatInt32(void* self, const char* name, i32* pData)
{
    return sus_GetStatInt32(self, name, pData);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamUserStats_GetStatFloat(void* self, const char* name, float* pData)
{
    return sus_GetStatFloat(self, name, pData);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamUserStats_SetStatInt32(void* self, const char* name, i32 nData)
{
    return sus_SetStatInt32(self, name, nData);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamUserStats_SetStatFloat(void* self, const char* name, float fData)
{
    return sus_SetStatFloat(self, name, fData);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamUserStats_GetAchievement(void* self, const char* name,
                                                                         steam_bool* pbAchieved)
{
    return sus_GetAchievement(self, name, pbAchieved);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamUserStats_SetAchievement(void* self, const char* name)
{
    return sus_SetAchievement(self, name);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamUserStats_ClearAchievement(void* self, const char* name)
{
    return sus_ClearAchievement(self, name);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamUserStats_StoreStats(void* self)
{
    return sus_StoreStats(self);
}

__declspec(dllexport) steam_bool SteamAPI_ISteamRemoteStorage_FileWrite(void* self, const char* pchFile,
                                                                        const void* pvData, i32 cubData)
{
    return srs_FileWrite(self, pchFile, pvData, cubData);
}
__declspec(dllexport) i32 SteamAPI_ISteamRemoteStorage_FileRead(void* self, const char* pchFile, void* pvData,
                                                                i32 cubDataToRead)
{
    return srs_FileRead(self, pchFile, pvData, cubDataToRead);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamRemoteStorage_FileExists(void* self, const char* pchFile)
{
    return srs_FileExists(self, pchFile);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamRemoteStorage_FileDelete(void* self, const char* pchFile)
{
    return srs_FileDelete(self, pchFile);
}
__declspec(dllexport) i32 SteamAPI_ISteamRemoteStorage_GetFileSize(void* self, const char* pchFile)
{
    return srs_GetFileSize(self, pchFile);
}
__declspec(dllexport) i64 SteamAPI_ISteamRemoteStorage_GetFileTimestamp(void* self, const char* pchFile)
{
    return srs_GetFileTimestamp(self, pchFile);
}
__declspec(dllexport) i32 SteamAPI_ISteamRemoteStorage_GetFileCount(void* self)
{
    return srs_GetFileCount(self);
}
__declspec(dllexport) const char* SteamAPI_ISteamRemoteStorage_GetFileNameAndSize(void* self, i32 iFile, i32* pnSize)
{
    return srs_GetFileNameAndSize(self, iFile, pnSize);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamRemoteStorage_GetQuota(void* self, u64* pnTotal, u64* puAvail)
{
    return srs_GetQuota(self, pnTotal, puAvail);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamRemoteStorage_IsCloudEnabledForAccount(void* self)
{
    return srs_IsCloudEnabled(self);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamRemoteStorage_IsCloudEnabledForApp(void* self)
{
    return srs_IsCloudEnabled(self);
}

__declspec(dllexport) steam_bool SteamAPI_ISteamInput_Init(void* self, steam_bool bExplicit)
{
    return sinput_Init(self, bExplicit);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamInput_Shutdown(void* self)
{
    return sinput_Shutdown(self);
}
__declspec(dllexport) void SteamAPI_ISteamInput_RunFrame(void* self, steam_bool bReserved)
{
    (void)self;
    (void)bReserved;
}
__declspec(dllexport) i32 SteamAPI_ISteamInput_GetConnectedControllers(void* self, u64* handlesOut)
{
    (void)self;
    (void)handlesOut;
    return 0;
}

__declspec(dllexport) steam_bool SteamAPI_ISteamController_Init(void* self)
{
    return sctrl_Init(self);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamController_Shutdown(void* self)
{
    return sinput_Shutdown(self);
}
__declspec(dllexport) void SteamAPI_ISteamController_RunFrame(void* self)
{
    (void)self;
}
__declspec(dllexport) i32 SteamAPI_ISteamController_GetConnectedControllers(void* self, u64* handlesOut)
{
    (void)self;
    (void)handlesOut;
    return 0;
}

__declspec(dllexport) i32 SteamAPI_ISteamClient_CreateSteamPipe(void* self)
{
    return sc_CreateSteamPipe(self);
}
__declspec(dllexport) steam_bool SteamAPI_ISteamClient_BReleaseSteamPipe(void* self, i32 pipe)
{
    return sc_BReleaseSteamPipe(self, pipe);
}
__declspec(dllexport) i32 SteamAPI_ISteamClient_ConnectToGlobalUser(void* self, i32 pipe)
{
    return sc_ConnectToGlobalUser(self, pipe);
}
__declspec(dllexport) void SteamAPI_ISteamClient_ReleaseUser(void* self, i32 pipe, i32 user)
{
    sc_ReleaseUser(self, pipe, user);
}
__declspec(dllexport) void* SteamAPI_ISteamClient_GetISteamUser(void* self, i32 u, i32 p, const char* ver)
{
    return sc_GetISteamUser(self, u, p, ver);
}
__declspec(dllexport) void* SteamAPI_ISteamClient_GetISteamFriends(void* self, i32 u, i32 p, const char* ver)
{
    return sc_GetISteamFriends(self, u, p, ver);
}
__declspec(dllexport) void* SteamAPI_ISteamClient_GetISteamUtils(void* self, i32 p, const char* ver)
{
    return sc_GetISteamUtils(self, p, ver);
}
__declspec(dllexport) void* SteamAPI_ISteamClient_GetISteamApps(void* self, i32 u, i32 p, const char* ver)
{
    return sc_GetISteamApps(self, u, p, ver);
}
__declspec(dllexport) void* SteamAPI_ISteamClient_GetISteamUserStats(void* self, i32 u, i32 p, const char* ver)
{
    return sc_GetISteamUserStats(self, u, p, ver);
}
__declspec(dllexport) void* SteamAPI_ISteamClient_GetISteamRemoteStorage(void* self, i32 u, i32 p, const char* ver)
{
    return sc_GetISteamRemoteStorage(self, u, p, ver);
}
__declspec(dllexport) void* SteamAPI_ISteamClient_GetISteamGenericInterface(void* self, i32 u, i32 p, const char* ver)
{
    return sc_GetISteamGenericInterface(self, u, p, ver);
}
