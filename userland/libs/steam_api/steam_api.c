/*
 * userland/libs/steam_api/steam_api.c
 *
 * Clean-room open-source DuetOS Steamworks API shim (`steam_api64.dll`,
 * PE32+ x86_64). Implements the public offline Steamworks C/C++ ABI so
 * DRM-free Steam games (Unity Steamworks.NET, Unreal OnlineSubsystemSteam,
 * native C++ titles) run cleanly offline on DuetOS with real FAT32-backed
 * `ISteamRemoteStorage` cloud saves (`/disk/0/steam_cloud/`), in-memory
 * `ISteamUserStats` achievements/stats, and `steam_appid.txt` AppID loading.
 *
 * Strictly clean-room public API shim — no DRM bypassing or circumvention.
 * Freestanding build: `userland/libs/steam_api/build.sh` at `/base:0x10510000`.
 */

#include "steam_appid_parse.h"
#include "steam_stats_codec.h"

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

/* Deterministic offline local SteamID64:
 * Universe=1 (Public), Type=1 (Individual), Instance=1 (Desktop), AccountID=1. */
#define DUET_STEAM_LOCAL_ID 0x0110000100000001ULL
#define DUET_STEAM_DEFAULT_APPID 480u
#define DUET_STEAM_PROCENV_ENV_VA 0x65000400ULL

/* ------------------------------------------------------------------
 * Native DuetOS syscall thunks (x86_64 int $0x80)
 * ------------------------------------------------------------------ */

#ifndef DUETOS_STEAM_HOST_TEST
static i64 steam_sys0(i64 nr)
{
    i64 rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(nr) : "memory");
    return rv;
}

static i64 steam_sys1(i64 nr, i64 a1)
{
    i64 rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(nr), "D"(a1) : "memory");
    return rv;
}

static i64 steam_sys2(i64 nr, i64 a1, i64 a2)
{
    i64 rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(nr), "D"(a1), "S"(a2) : "memory");
    return rv;
}

static i64 steam_sys3(i64 nr, i64 a1, i64 a2, i64 a3)
{
    i64 rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "memory");
    return rv;
}

static i64 steam_sys4(i64 nr, i64 a1, i64 a2, i64 a3, i64 a4)
{
    i64 rv;
    register i64 r10_reg __asm__("r10") = a4;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10_reg) : "memory");
    return rv;
}
#endif /* !DUETOS_STEAM_HOST_TEST */

/* ------------------------------------------------------------------
 * Freestanding string / memory helpers
 * ------------------------------------------------------------------ */

static u32 steam_strlen(const char* s)
{
    u32 n = 0u;
    if (!s)
        return 0u;
    while (s[n] != '\0')
        ++n;
    return n;
}

static int steam_streq(const char* a, const char* b)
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

static int steam_startswith(const char* s, const char* prefix)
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

static void steam_copy_str(char* dst, u32 cap, const char* src)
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

/* ------------------------------------------------------------------
 * Global offline Steamworks state
 * ------------------------------------------------------------------ */

static int g_steam_initialized = 0;
static u32 g_steam_appid = 0u;
static u64 g_steam_init_ns = 0ULL;
static u64 g_steam_init_counter = 1ULL;
static int g_steam_cloud_dir_ready = 0;

/* In-memory stats & achievements (ISteamUserStats), persisted to FAT32. */
#define DUET_STEAM_MAX_CLOUD_INDEX 32u

struct SteamCloudIndexSlot
{
    int in_use;
    i32 size;
    char rel_name[64];
};

static struct SteamStatSlot g_stats[DUET_STEAM_MAX_STATS];
static struct SteamAchSlot g_achs[DUET_STEAM_MAX_ACHS];
static struct SteamCloudIndexSlot g_cloud_index[DUET_STEAM_MAX_CLOUD_INDEX];
static u8 g_stats_io_buf[DUET_STEAM_STATS_BUF_CAP];
static u32 g_steam_tmp_seq = 1u;

/* Callback registration table (clean-room offline dispatch). */
#define DUET_STEAM_MAX_CALLBACKS 32u

struct SteamCallbackEntry
{
    int in_use;
    void* callback_obj;
    i32 callback_id;
};

static struct SteamCallbackEntry g_callbacks[DUET_STEAM_MAX_CALLBACKS];

/* ------------------------------------------------------------------
 * AppID discovery (`steam_appid.txt` + `SteamAppId` env fallback)
 * ------------------------------------------------------------------ */

static u32 steam_try_read_appid_file(const char* path)
{
    const u32 plen = steam_strlen(path);
    if (plen == 0u)
        return 0u;
    const i64 h = steam_sys2(20 /* SYS_FILE_OPEN */, (i64)(u64)path, (i64)plen);
    if (h < 0)
        return 0u;
    char buf[64];
    const i64 got = steam_sys3(21 /* SYS_FILE_READ */, h, (i64)(u64)buf, (i64)sizeof(buf));
    (void)steam_sys1(22 /* SYS_FILE_CLOSE */, h);
    if (got <= 0)
        return 0u;
    return DuetSteamParseAppIdText(buf, (u32)got);
}

static u32 steam_try_read_appid_env(void)
{
    const u16* env = (const u16*)DUET_STEAM_PROCENV_ENV_VA;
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
        ++idx; /* skip NUL separator */
    }
    return 0u;
}

static void steam_ensure_appid_loaded(void)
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
        u32 id = steam_try_read_appid_file(kPaths[i]);
        if (id != 0u)
        {
            g_steam_appid = id;
            return;
        }
    }
    u32 env_id = steam_try_read_appid_env();
    g_steam_appid = (env_id != 0u) ? env_id : DUET_STEAM_DEFAULT_APPID;
}

static void steam_ensure_cloud_dir(void)
{
    if (g_steam_cloud_dir_ready)
        return;
    static const char kDir[] = "/disk/0/steam_cloud";
    (void)steam_sys2(180 /* SYS_FILE_MKDIR */, (i64)(u64)kDir, (i64)(sizeof(kDir) - 1u));
    g_steam_cloud_dir_ready = 1;
}

static steam_bool steam_atomic_write_path(const char* kpath, u32 plen, const void* pvData, u32 cubData)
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

    steam_ensure_cloud_dir();
    /* Only unlink a stale staging temp file, NEVER the live destination path. */
    (void)steam_sys2(143 /* SYS_FILE_UNLINK */, (i64)(u64)tmp, (i64)tlen);

    const i64 h = steam_sys4(44 /* SYS_FILE_CREATE */, (i64)(u64)tmp, (i64)tlen, 0, 0);
    if (h < 0)
        return STEAM_FALSE;

    const u8* src = (const u8*)pvData;
    u32 written = 0u;
    while (written < cubData)
    {
        const i64 rc = steam_sys3(43 /* SYS_FILE_WRITE */, h, (i64)(u64)(src + written), (i64)(cubData - written));
        if (rc <= 0)
        {
            (void)steam_sys1(22 /* SYS_FILE_CLOSE */, h);
            (void)steam_sys2(143 /* SYS_FILE_UNLINK */, (i64)(u64)tmp, (i64)tlen);
            return STEAM_FALSE;
        }
        written += (u32)rc;
    }
    (void)steam_sys1(22 /* SYS_FILE_CLOSE */, h);

    if (steam_sys4(144 /* SYS_FILE_RENAME */, (i64)(u64)tmp, (i64)tlen, (i64)(u64)kpath, (i64)plen) != 0)
    {
        (void)steam_sys2(143 /* SYS_FILE_UNLINK */, (i64)(u64)tmp, (i64)tlen);
        return STEAM_FALSE;
    }
    return STEAM_TRUE;
}

static void steam_cloud_index_record(const char* rel_name, i32 size)
{
    if (!rel_name || rel_name[0] == '\0')
        return;
    int free_slot = -1;
    for (u32 i = 0u; i < DUET_STEAM_MAX_CLOUD_INDEX; ++i)
    {
        if (g_cloud_index[i].in_use && steam_streq(g_cloud_index[i].rel_name, rel_name))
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
        steam_copy_str(g_cloud_index[free_slot].rel_name, (u32)sizeof(g_cloud_index[free_slot].rel_name), rel_name);
    }
}

static void steam_cloud_index_remove(const char* rel_name)
{
    for (u32 i = 0u; i < DUET_STEAM_MAX_CLOUD_INDEX; ++i)
    {
        if (g_cloud_index[i].in_use && steam_streq(g_cloud_index[i].rel_name, rel_name))
            g_cloud_index[i].in_use = 0;
    }
}

/* ------------------------------------------------------------------
 * Generic safe fallback vtable method (prevents NULL/OOB jumps across
 * Steamworks SDK 1.35..1.60 interface version variations)
 * ------------------------------------------------------------------ */

static u64 steam_vstub_zero(void* self)
{
    (void)self;
    return 0ULL;
}

static const char* steam_vstub_empty_str(void* self)
{
    (void)self;
    return "";
}

/* Forward declarations of interface singletons & version router. */
static void* steam_lookup_interface(const char* version);

/* ------------------------------------------------------------------
 * ISteamUser (SteamUser016..023)
 * ------------------------------------------------------------------ */

static i32 su_GetHSteamUser(void* self)
{
    (void)self;
    return 1;
}

static steam_bool su_BLoggedOn(void* self)
{
    (void)self;
    return STEAM_TRUE;
}

/* MSVC x64 C++ ABI: CSteamID (8-byte non-POD/class with ctors in Steamworks)
 * is returned via hidden out-pointer in rdx when called as C++ virtual method,
 * OR in rax when called via C flat API. Wait: in C++ Steamworks SDK, CSteamID
 * has a user-declared constructor, so MSVC x64 returns it via hidden sret ptr
 * in rdx (and returns rdx in rax)! Writing *out_id = DUET_STEAM_LOCAL_ID when
 * out_id looks like a valid user stack/heap pointer (> 0x10000) AND returning
 * out_id handles MSVC C++ sret cleanly, while C flat API uses its own scalar
 * u64 returning export SteamAPI_ISteamUser_GetSteamID! */
static u64* su_GetSteamID_cpp(void* self, u64* out_id)
{
    (void)self;
    if (out_id != STEAM_NULL)
        *out_id = DUET_STEAM_LOCAL_ID;
    return out_id;
}

static steam_bool su_GetUserDataFolder(void* self, char* pchBuffer, i32 cubBuffer)
{
    (void)self;
    if (!pchBuffer || cubBuffer <= 0)
        return STEAM_FALSE;
    steam_copy_str(pchBuffer, (u32)cubBuffer, "X:\\steam_cloud");
    return STEAM_TRUE;
}

static u32 su_GetAuthSessionTicket(void* self, void* pTicket, i32 cbMaxTicket, u32* pcbTicket, const void* pIdentity)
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
    (void*)su_GetHSteamUser,        /* 0: GetHSteamUser */
    (void*)su_BLoggedOn,            /* 1: BLoggedOn */
    (void*)su_GetSteamID_cpp,       /* 2: GetSteamID */
    (void*)steam_vstub_zero,        /* 3: InitiateGameConnection */
    (void*)steam_vstub_zero,        /* 4: TerminateGameConnection */
    (void*)steam_vstub_zero,        /* 5: TrackAppUsageEvent */
    (void*)su_GetUserDataFolder,    /* 6: GetUserDataFolder */
    (void*)steam_vstub_zero,        /* 7: StartVoiceRecording */
    (void*)steam_vstub_zero,        /* 8: StopVoiceRecording */
    (void*)steam_vstub_zero,        /* 9: GetAvailableVoice */
    (void*)steam_vstub_zero,        /* 10: GetVoice */
    (void*)steam_vstub_zero,        /* 11: DecompressVoice */
    (void*)steam_vstub_zero,        /* 12: GetVoiceOptimalSampleRate */
    (void*)su_GetAuthSessionTicket, /* 13: GetAuthSessionTicket */
    (void*)steam_vstub_zero,        /* 14: BeginAuthSession */
    (void*)steam_vstub_zero,        /* 15: EndAuthSession */
    (void*)steam_vstub_zero,        /* 16: CancelAuthTicket */
    (void*)steam_vstub_zero,        /* 17: UserHasLicenseForApp (0 = HasLicense) */
    (void*)steam_vstub_zero,        /* 18: BIsBehindNAT */
    (void*)steam_vstub_zero,        /* 19: AdvertiseGame */
    (void*)steam_vstub_zero,        /* 20: RequestEncryptedAppTicket */
    (void*)steam_vstub_zero,        /* 21: GetEncryptedAppTicket */
    (void*)steam_vstub_zero,        /* 22: GetGameBadgeLevel */
    (void*)steam_vstub_zero,        /* 23: GetPlayerSteamLevel */
    (void*)steam_vstub_zero,        /* 24: RequestStoreAuthURL */
    (void*)steam_vstub_zero,        /* 25: BIsPhoneVerified */
    (void*)steam_vstub_zero,        /* 26: BIsTwoFactorEnabled */
    (void*)steam_vstub_zero,        /* 27: BIsPhoneIdentifying */
    (void*)steam_vstub_zero,        /* 28: BIsPhoneRequiringVerification */
    (void*)steam_vstub_zero,        /* 29: GetMarketEligibility */
    (void*)steam_vstub_zero,        /* 30..47 padding */
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
};
static struct
{
    void* const* vtbl;
} g_obj_user = {g_vtable_user};

/* ------------------------------------------------------------------
 * ISteamFriends (SteamFriends013..017)
 * ------------------------------------------------------------------ */

static const char* sf_GetPersonaName(void* self)
{
    (void)self;
    return "DuetOS Player";
}

static i32 sf_GetPersonaState(void* self)
{
    (void)self;
    return 1; /* k_EPersonaStateOnline */
}

static i32 sf_GetFriendCount(void* self, i32 flags)
{
    (void)self;
    (void)flags;
    return 0;
}

static void* const g_vtable_friends[64] = {
    (void*)sf_GetPersonaName,  /* 0: GetPersonaName */
    (void*)steam_vstub_zero,   /* 1: SetPersonaName */
    (void*)sf_GetPersonaState, /* 2: GetPersonaState */
    (void*)sf_GetFriendCount,  /* 3: GetFriendCount */
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_empty_str,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,   (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
};
static struct
{
    void* const* vtbl;
} g_obj_friends = {g_vtable_friends};

/* ------------------------------------------------------------------
 * ISteamUtils (SteamUtils007..010)
 * ------------------------------------------------------------------ */

static u32 sutil_GetSecondsSinceAppActive(void* self)
{
    (void)self;
    u64 now = (u64)steam_sys0(18 /* SYS_NOW_NS */);
    if (g_steam_init_ns == 0ULL || now <= g_steam_init_ns)
        return 0u;
    return (u32)((now - g_steam_init_ns) / 1000000000ULL);
}

static u32 sutil_GetSecondsSinceComputerActive(void* self)
{
    (void)self;
    return (u32)((u64)steam_sys0(18 /* SYS_NOW_NS */) / 1000000000ULL);
}

static i32 sutil_GetConnectedUniverse(void* self)
{
    (void)self;
    return 1; /* k_EUniversePublic */
}

static u32 sutil_GetServerRealTime(void* self)
{
    (void)self;
    return 1767225600u + (u32)((u64)steam_sys0(18 /* SYS_NOW_NS */) / 1000000000ULL);
}

static const char* sutil_GetIPCountry(void* self)
{
    (void)self;
    return "US";
}

static u8 sutil_GetCurrentBatteryPower(void* self)
{
    (void)self;
    return 255u; /* AC power */
}

static u32 sutil_GetAppID(void* self)
{
    (void)self;
    steam_ensure_appid_loaded();
    return g_steam_appid;
}

static const char* sutil_GetSteamUILanguage(void* self)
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
    (void*)steam_vstub_zero,                    /* 5: GetImageSize */
    (void*)steam_vstub_zero,                    /* 6: GetImageRGBA */
    (void*)steam_vstub_zero,                    /* 7: GetCSERIPPort */
    (void*)sutil_GetCurrentBatteryPower,        /* 8 */
    (void*)sutil_GetAppID,                      /* 9 */
    (void*)steam_vstub_zero,                    /* 10: SetOverlayNotificationPosition */
    (void*)steam_vstub_zero,                    /* 11: IsAPICallCompleted */
    (void*)steam_vstub_zero,                    /* 12: GetAPICallFailureReason */
    (void*)steam_vstub_zero,                    /* 13: GetAPICallResult */
    (void*)steam_vstub_zero,                    /* 14: RunFrame */
    (void*)steam_vstub_zero,                    /* 15: GetIPCCallCount */
    (void*)steam_vstub_zero,                    /* 16: SetWarningMessageHook */
    (void*)steam_vstub_zero,                    /* 17: IsOverlayEnabled (false) */
    (void*)steam_vstub_zero,                    /* 18: BOverlayNeedsPresent */
    (void*)steam_vstub_zero,                    /* 19: CheckFileSignature */
    (void*)steam_vstub_zero,                    /* 20: ShowGamepadTextInput */
    (void*)steam_vstub_zero,                    /* 21: GetEnteredGamepadTextLength */
    (void*)steam_vstub_zero,                    /* 22: GetEnteredGamepadTextInput */
    (void*)sutil_GetSteamUILanguage,            /* 23: GetSteamUILanguage */
    (void*)steam_vstub_zero,                    /* 24: IsSteamRunningInVR */
    (void*)steam_vstub_zero,                    /* 25: SetOverlayNotificationInset */
    (void*)steam_vstub_zero,                    /* 26: IsSteamInBigPictureMode */
    (void*)steam_vstub_zero,                    /* 27: StartVRDashboard */
    (void*)steam_vstub_zero,                    /* 28: IsVRHeadsetStreamingEnabled */
    (void*)steam_vstub_zero,                    /* 29: SetVRHeadsetStreamingEnabled */
    (void*)steam_vstub_zero,                    /* 30: IsSteamChinaLauncher */
    (void*)steam_vstub_zero,                    /* 31: InitFilterText */
    (void*)steam_vstub_zero,                    /* 32: FilterText */
    (void*)steam_vstub_zero,                    /* 33: GetIPv6ConnectivityState */
    (void*)steam_vstub_zero,                    /* 34: IsSteamRunningOnSteamDeck */
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
};
static struct
{
    void* const* vtbl;
} g_obj_utils = {g_vtable_utils};

/* ------------------------------------------------------------------
 * ISteamApps (STEAMAPPS_INTERFACE_VERSION006..008)
 * ------------------------------------------------------------------ */

static steam_bool sa_BIsSubscribed(void* self)
{
    (void)self;
    return STEAM_TRUE;
}

static steam_bool sa_BIsLowViolence(void* self)
{
    (void)self;
    return STEAM_FALSE;
}

static steam_bool sa_BIsCybercafe(void* self)
{
    (void)self;
    return STEAM_FALSE;
}

static steam_bool sa_BIsVACBanned(void* self)
{
    (void)self;
    return STEAM_FALSE;
}

static const char* sa_GetCurrentGameLanguage(void* self)
{
    (void)self;
    return "english";
}

static const char* sa_GetAvailableGameLanguages(void* self)
{
    (void)self;
    return "english";
}

static steam_bool sa_BIsSubscribedApp(void* self, u32 app_id)
{
    (void)self;
    steam_ensure_appid_loaded();
    return (app_id == 0u || app_id == g_steam_appid) ? STEAM_TRUE : STEAM_FALSE;
}

static steam_bool sa_BIsDlcInstalled(void* self, u32 dlc_id)
{
    (void)self;
    (void)dlc_id;
    return STEAM_FALSE;
}

static u32 sa_GetEarliestPurchaseUnixTime(void* self, u32 app_id)
{
    (void)self;
    (void)app_id;
    return 1700000000u;
}

static u32 sa_GetAppInstallDir(void* self, u32 app_id, char* pchFolder, u32 cchFolderBufferSize)
{
    (void)self;
    (void)app_id;
    if (!pchFolder || cchFolderBufferSize < 4u)
        return 0u;
    steam_copy_str(pchFolder, cchFolderBufferSize, "X:\\");
    return 3u;
}

static u64* sa_GetAppOwner_cpp(void* self, u64* out_id)
{
    (void)self;
    if (out_id)
        *out_id = DUET_STEAM_LOCAL_ID;
    return out_id;
}

static i32 sa_GetAppBuildId(void* self)
{
    (void)self;
    return 1;
}

static void* const g_vtable_apps[40] = {
    (void*)sa_BIsSubscribed,               /* 0: BIsSubscribed */
    (void*)sa_BIsLowViolence,              /* 1: BIsLowViolence */
    (void*)sa_BIsCybercafe,                /* 2: BIsCybercafe */
    (void*)sa_BIsVACBanned,                /* 3: BIsVACBanned */
    (void*)sa_GetCurrentGameLanguage,      /* 4: GetCurrentGameLanguage */
    (void*)sa_GetAvailableGameLanguages,   /* 5: GetAvailableGameLanguages */
    (void*)sa_BIsSubscribedApp,            /* 6: BIsSubscribedApp */
    (void*)sa_BIsDlcInstalled,             /* 7: BIsDlcInstalled */
    (void*)sa_GetEarliestPurchaseUnixTime, /* 8: GetEarliestPurchaseUnixTime */
    (void*)steam_vstub_zero,               /* 9: BIsSubscribedFromFreeWeekend */
    (void*)steam_vstub_zero,               /* 10: GetDLCCount */
    (void*)steam_vstub_zero,               /* 11: BGetDLCDataByIndex */
    (void*)steam_vstub_zero,               /* 12: InstallDLC */
    (void*)steam_vstub_zero,               /* 13: UninstallDLC */
    (void*)steam_vstub_zero,               /* 14: RequestAppProofOfPurchaseKey */
    (void*)steam_vstub_zero,               /* 15: GetCurrentBetaName */
    (void*)steam_vstub_zero,               /* 16: MarkContentCorrupt */
    (void*)steam_vstub_zero,               /* 17: GetInstalledDepots */
    (void*)sa_GetAppInstallDir,            /* 18: GetAppInstallDir */
    (void*)sa_BIsSubscribedApp,            /* 19: BIsAppInstalled */
    (void*)sa_GetAppOwner_cpp,             /* 20: GetAppOwner */
    (void*)steam_vstub_empty_str,          /* 21: GetLaunchQueryParam */
    (void*)steam_vstub_zero,               /* 22: GetDlcDownloadProgress */
    (void*)sa_GetAppBuildId,               /* 23: GetAppBuildId */
    (void*)steam_vstub_zero,               /* 24: RequestAllProofOfPurchaseKeys */
    (void*)steam_vstub_zero,               /* 25: GetFileDetails */
    (void*)steam_vstub_zero,               /* 26: GetLaunchCommandLine */
    (void*)steam_vstub_zero,               /* 27: BIsSubscribedFromFamilySharing */
    (void*)steam_vstub_zero,               /* 28: BIsTimedTrial */
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
};
static struct
{
    void* const* vtbl;
} g_obj_apps = {g_vtable_apps};

/* ------------------------------------------------------------------
 * ISteamUserStats (STEAMUSERSTATS_INTERFACE_VERSION011..013)
 * ------------------------------------------------------------------ */

static steam_bool sus_RequestCurrentStats(void* self)
{
    (void)self;
    steam_ensure_appid_loaded();
    char spath[96];
    const u32 slen = DuetSteamBuildStatsPath(g_steam_appid, spath, (u32)sizeof(spath));
    if (slen == 0u)
        return STEAM_FALSE;
    const i64 h = steam_sys2(20 /* SYS_FILE_OPEN */, (i64)(u64)spath, (i64)slen);
    if (h < 0)
        return STEAM_TRUE;
    u32 total = 0u;
    while (total < (u32)sizeof(g_stats_io_buf))
    {
        const i64 got = steam_sys3(21 /* SYS_FILE_READ */, h, (i64)(u64)(g_stats_io_buf + total),
                                   (i64)((u32)sizeof(g_stats_io_buf) - total));
        if (got <= 0)
            break;
        total += (u32)got;
    }
    (void)steam_sys1(22 /* SYS_FILE_CLOSE */, h);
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
        if (g_stats[i].in_use && steam_streq(g_stats[i].name, name))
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
    steam_copy_str(g_stats[free_idx].name, (u32)sizeof(g_stats[free_idx].name), name);
    return &g_stats[free_idx];
}

static struct SteamAchSlot* sus_find_ach(const char* name, int create)
{
    if (!name || name[0] == '\0')
        return STEAM_NULL;
    int free_idx = -1;
    for (u32 i = 0u; i < DUET_STEAM_MAX_ACHS; ++i)
    {
        if (g_achs[i].in_use && steam_streq(g_achs[i].name, name))
            return &g_achs[i];
        if (!g_achs[i].in_use && free_idx < 0)
            free_idx = (int)i;
    }
    if (!create || free_idx < 0)
        return STEAM_NULL;
    g_achs[free_idx].in_use = 1;
    g_achs[free_idx].unlocked = STEAM_FALSE;
    g_achs[free_idx].unlock_time = 0u;
    steam_copy_str(g_achs[free_idx].name, (u32)sizeof(g_achs[free_idx].name), name);
    return &g_achs[free_idx];
}

static steam_bool sus_GetStatInt32(void* self, const char* name, i32* pData)
{
    (void)self;
    if (!pData)
        return STEAM_FALSE;
    struct SteamStatSlot* s = sus_find_stat(name, 0);
    *pData = s ? s->ival : 0;
    return STEAM_TRUE;
}

static steam_bool sus_GetStatFloat(void* self, const char* name, float* pData)
{
    (void)self;
    if (!pData)
        return STEAM_FALSE;
    struct SteamStatSlot* s = sus_find_stat(name, 0);
    *pData = s ? s->fval : 0.0f;
    return STEAM_TRUE;
}

static steam_bool sus_SetStatInt32(void* self, const char* name, i32 nData)
{
    (void)self;
    struct SteamStatSlot* s = sus_find_stat(name, 1);
    if (!s)
        return STEAM_FALSE;
    s->is_float = 0;
    s->ival = nData;
    return STEAM_TRUE;
}

static steam_bool sus_SetStatFloat(void* self, const char* name, float fData)
{
    (void)self;
    struct SteamStatSlot* s = sus_find_stat(name, 1);
    if (!s)
        return STEAM_FALSE;
    s->is_float = 1;
    s->fval = fData;
    return STEAM_TRUE;
}

static steam_bool sus_UpdateAvgRateStat(void* self, const char* name, float count_this_session, double session_len)
{
    (void)self;
    (void)name;
    (void)count_this_session;
    (void)session_len;
    return STEAM_TRUE;
}

static steam_bool sus_GetAchievement(void* self, const char* name, steam_bool* pbAchieved)
{
    (void)self;
    if (!pbAchieved)
        return STEAM_FALSE;
    struct SteamAchSlot* a = sus_find_ach(name, 0);
    *pbAchieved = a ? a->unlocked : STEAM_FALSE;
    return STEAM_TRUE;
}

static steam_bool sus_SetAchievement(void* self, const char* name)
{
    (void)self;
    struct SteamAchSlot* a = sus_find_ach(name, 1);
    if (!a)
        return STEAM_FALSE;
    a->unlocked = STEAM_TRUE;
    a->unlock_time = sutil_GetServerRealTime(STEAM_NULL);
    return STEAM_TRUE;
}

static steam_bool sus_ClearAchievement(void* self, const char* name)
{
    (void)self;
    struct SteamAchSlot* a = sus_find_ach(name, 1);
    if (!a)
        return STEAM_FALSE;
    a->unlocked = STEAM_FALSE;
    a->unlock_time = 0u;
    return STEAM_TRUE;
}

static steam_bool sus_GetAchievementAndUnlockTime(void* self, const char* name, steam_bool* pbAchieved, u32* punTime)
{
    (void)self;
    struct SteamAchSlot* a = sus_find_ach(name, 0);
    if (pbAchieved)
        *pbAchieved = a ? a->unlocked : STEAM_FALSE;
    if (punTime)
        *punTime = a ? a->unlock_time : 0u;
    return STEAM_TRUE;
}

static steam_bool sus_StoreStats(void* self)
{
    (void)self;
    steam_ensure_appid_loaded();
    char spath[96];
    const u32 slen = DuetSteamBuildStatsPath(g_steam_appid, spath, (u32)sizeof(spath));
    if (slen == 0u)
        return STEAM_FALSE;
    const u32 blob_len = DuetSteamEncodeStats(g_stats, DUET_STEAM_MAX_STATS, g_achs, DUET_STEAM_MAX_ACHS,
                                              g_stats_io_buf, (u32)sizeof(g_stats_io_buf));
    if (blob_len == 0u)
        return STEAM_FALSE;
    return steam_atomic_write_path(spath, slen, g_stats_io_buf, blob_len);
}

static void* const g_vtable_userstats[48] = {
    (void*)sus_RequestCurrentStats,         /* 0: RequestCurrentStats */
    (void*)sus_GetStatInt32,                /* 1: GetStat(int32) */
    (void*)sus_GetStatFloat,                /* 2: GetStat(float) */
    (void*)sus_SetStatInt32,                /* 3: SetStat(int32) */
    (void*)sus_SetStatFloat,                /* 4: SetStat(float) */
    (void*)sus_UpdateAvgRateStat,           /* 5: UpdateAvgRateStat */
    (void*)sus_GetAchievement,              /* 6: GetAchievement */
    (void*)sus_SetAchievement,              /* 7: SetAchievement */
    (void*)sus_ClearAchievement,            /* 8: ClearAchievement */
    (void*)sus_GetAchievementAndUnlockTime, /* 9: GetAchievementAndUnlockTime */
    (void*)sus_StoreStats,                  /* 10: StoreStats */
    (void*)steam_vstub_zero,                /* 11..47 */
    (void*)steam_vstub_empty_str,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
};
static struct
{
    void* const* vtbl;
} g_obj_userstats = {g_vtable_userstats};

/* ------------------------------------------------------------------
 * ISteamRemoteStorage — real FAT32-backed `/disk/0/steam_cloud/`
 * ------------------------------------------------------------------ */

static steam_bool srs_FileWrite(void* self, const char* pchFile, const void* pvData, i32 cubData)
{
    (void)self;
    if (!pchFile || cubData < 0 || (cubData > 0 && !pvData))
        return STEAM_FALSE;
    steam_ensure_appid_loaded();
    char kpath[224];
    u32 plen = DuetSteamSanitizeCloudPathForApp(g_steam_appid, pchFile, kpath, (u32)sizeof(kpath));
    if (plen == 0u)
        return STEAM_FALSE;
    if (!steam_atomic_write_path(kpath, plen, pvData, (u32)cubData))
        return STEAM_FALSE;
    steam_cloud_index_record(pchFile, cubData);
    return STEAM_TRUE;
}

static i32 srs_FileRead(void* self, const char* pchFile, void* pvData, i32 cubDataToRead)
{
    (void)self;
    if (!pchFile || !pvData || cubDataToRead <= 0)
        return 0;
    steam_ensure_appid_loaded();
    char kpath[224];
    u32 plen = DuetSteamSanitizeCloudPathForApp(g_steam_appid, pchFile, kpath, (u32)sizeof(kpath));
    if (plen == 0u)
        return 0;
    i64 h = steam_sys2(20 /* SYS_FILE_OPEN */, (i64)(u64)kpath, (i64)plen);
    if (h < 0)
        return 0;
    u8* dst = (u8*)pvData;
    i32 total = 0;
    while (total < cubDataToRead)
    {
        i64 got = steam_sys3(21 /* SYS_FILE_READ */, h, (i64)(u64)(dst + total), (i64)(cubDataToRead - total));
        if (got <= 0)
            break;
        total += (i32)got;
    }
    (void)steam_sys1(22 /* SYS_FILE_CLOSE */, h);
    return total;
}

static steam_bool srs_FileForget(void* self, const char* pchFile)
{
    (void)self;
    steam_cloud_index_remove(pchFile);
    return STEAM_TRUE;
}

static steam_bool srs_FileDelete(void* self, const char* pchFile)
{
    (void)self;
    steam_ensure_appid_loaded();
    char kpath[224];
    u32 plen = DuetSteamSanitizeCloudPathForApp(g_steam_appid, pchFile, kpath, (u32)sizeof(kpath));
    if (plen == 0u)
        return STEAM_FALSE;
    i64 rc = steam_sys2(143 /* SYS_FILE_UNLINK */, (i64)(u64)kpath, (i64)plen);
    steam_cloud_index_remove(pchFile);
    return rc == 0 ? STEAM_TRUE : STEAM_FALSE;
}

static steam_bool srs_FileExists(void* self, const char* pchFile)
{
    (void)self;
    steam_ensure_appid_loaded();
    char kpath[224];
    u32 plen = DuetSteamSanitizeCloudPathForApp(g_steam_appid, pchFile, kpath, (u32)sizeof(kpath));
    if (plen == 0u)
        return STEAM_FALSE;
    u8 info[56];
    for (u32 i = 0u; i < (u32)sizeof(info); ++i)
        info[i] = 0u;
    i64 rc =
        steam_sys4(151 /* SYS_FILE_QUERY_ATTRIBUTES */, (i64)(u64)kpath, (i64)plen, (i64)(u64)info, (i64)sizeof(info));
    return rc == 0 ? STEAM_TRUE : STEAM_FALSE;
}

static i32 srs_GetFileSize(void* self, const char* pchFile)
{
    (void)self;
    steam_ensure_appid_loaded();
    char kpath[224];
    u32 plen = DuetSteamSanitizeCloudPathForApp(g_steam_appid, pchFile, kpath, (u32)sizeof(kpath));
    if (plen == 0u)
        return 0;
    i64 h = steam_sys2(20 /* SYS_FILE_OPEN */, (i64)(u64)kpath, (i64)plen);
    if (h < 0)
        return 0;
    u64 sz = 0ULL;
    i64 rc = steam_sys2(24 /* SYS_FILE_FSTAT */, h, (i64)(u64)&sz);
    (void)steam_sys1(22 /* SYS_FILE_CLOSE */, h);
    if (rc != 0 || sz > 0x7FFFFFFFULL)
        return 0;
    return (i32)sz;
}

static i64 srs_GetFileTimestamp(void* self, const char* pchFile)
{
    (void)self;
    return srs_FileExists(STEAM_NULL, pchFile) ? (i64)sutil_GetServerRealTime(STEAM_NULL) : 0LL;
}

static i32 srs_GetFileCount(void* self)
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

static const char* srs_GetFileNameAndSize(void* self, i32 iFile, i32* pnFileSizeInBytes)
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

static steam_bool srs_GetQuota(void* self, u64* pnTotalBytes, u64* puAvailableBytes)
{
    (void)self;
    if (pnTotalBytes)
        *pnTotalBytes = 100ULL * 1024ULL * 1024ULL;
    if (puAvailableBytes)
        *puAvailableBytes = 99ULL * 1024ULL * 1024ULL;
    return STEAM_TRUE;
}

static steam_bool srs_IsCloudEnabled(void* self)
{
    (void)self;
    return STEAM_TRUE;
}

static void* const g_vtable_remote_storage[48] = {
    (void*)srs_FileWrite,          /* 0: FileWrite */
    (void*)srs_FileRead,           /* 1: FileRead */
    (void*)steam_vstub_zero,       /* 2: FileWriteAsync */
    (void*)steam_vstub_zero,       /* 3: FileReadAsync */
    (void*)steam_vstub_zero,       /* 4: FileReadAsyncComplete */
    (void*)srs_FileForget,         /* 5: FileForget */
    (void*)srs_FileDelete,         /* 6: FileDelete */
    (void*)steam_vstub_zero,       /* 7: FileShare */
    (void*)steam_vstub_zero,       /* 8: SetSyncPlatforms */
    (void*)steam_vstub_zero,       /* 9: FileWriteStreamOpen */
    (void*)steam_vstub_zero,       /* 10: FileWriteStreamWriteChunk */
    (void*)steam_vstub_zero,       /* 11: FileWriteStreamClose */
    (void*)steam_vstub_zero,       /* 12: FileWriteStreamCancel */
    (void*)srs_FileExists,         /* 13: FileExists */
    (void*)srs_FileExists,         /* 14: FilePersisted */
    (void*)srs_GetFileSize,        /* 15: GetFileSize */
    (void*)srs_GetFileTimestamp,   /* 16: GetFileTimestamp */
    (void*)steam_vstub_zero,       /* 17: GetSyncPlatforms */
    (void*)srs_GetFileCount,       /* 18: GetFileCount */
    (void*)srs_GetFileNameAndSize, /* 19: GetFileNameAndSize */
    (void*)srs_GetQuota,           /* 20: GetQuota */
    (void*)srs_IsCloudEnabled,     /* 21: IsCloudEnabledForAccount */
    (void*)srs_IsCloudEnabled,     /* 22: IsCloudEnabledForApp */
    (void*)steam_vstub_zero,       /* 23: SetCloudEnabledForApp */
    (void*)steam_vstub_zero,       (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,       (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,       (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,       (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,       (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,       (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
};
static struct
{
    void* const* vtbl;
} g_obj_remote_storage = {g_vtable_remote_storage};

/* ------------------------------------------------------------------
 * ISteamInput / ISteamController (offline clean-room stubs)
 * ------------------------------------------------------------------ */

static steam_bool sinput_Init(void* self, steam_bool bExplicitlyCallRunFrame)
{
    (void)self;
    (void)bExplicitlyCallRunFrame;
    return STEAM_TRUE;
}

static steam_bool sinput_Shutdown(void* self)
{
    (void)self;
    return STEAM_TRUE;
}

static void* const g_vtable_input[64] = {
    (void*)sinput_Init,      /* 0: Init */
    (void*)sinput_Shutdown,  /* 1: Shutdown */
    (void*)steam_vstub_zero, /* 2: SetInputActionManifestFilePath / RunFrame */
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
};
static struct
{
    void* const* vtbl;
} g_obj_input = {g_vtable_input};

static struct
{
    void* const* vtbl;
} g_obj_controller = {g_vtable_input};

/* ------------------------------------------------------------------
 * Generic offline vtables for Matchmaking, Networking, Screenshots,
 * HTTP, UGC, Inventory, NetworkingSockets, NetworkingUtils, GameServer,
 * Music, Video, HTMLSurface, Parties, ParentalSettings, RemotePlay.
 * ------------------------------------------------------------------ */

static void* const g_vtable_generic[64] = {
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
    (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero, (void*)steam_vstub_zero,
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

static i32 sc_CreateSteamPipe(void* self)
{
    (void)self;
    return 1;
}

static steam_bool sc_BReleaseSteamPipe(void* self, i32 pipe)
{
    (void)self;
    (void)pipe;
    return STEAM_TRUE;
}

static i32 sc_ConnectToGlobalUser(void* self, i32 pipe)
{
    (void)self;
    (void)pipe;
    return 1;
}

static i32 sc_CreateLocalUser(void* self, i32* pipe, i32 account_type)
{
    (void)self;
    (void)account_type;
    if (pipe)
        *pipe = 1;
    return 1;
}

static void sc_ReleaseUser(void* self, i32 pipe, i32 user)
{
    (void)self;
    (void)pipe;
    (void)user;
}

static void* sc_GetISteamUser(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_user;
}

static void* sc_GetISteamGameServer(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_gameserver;
}

static void* sc_GetISteamFriends(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_friends;
}

static void* sc_GetISteamUtils(void* self, i32 p, const char* ver)
{
    (void)self;
    (void)p;
    (void)ver;
    return &g_obj_utils;
}

static void* sc_GetISteamMatchmaking(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_matchmaking;
}

static void* sc_GetISteamMatchmakingServers(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_matchmaking_servers;
}

static void* sc_GetISteamGenericInterface(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    return steam_lookup_interface(ver);
}

static void* sc_GetISteamUserStats(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_userstats;
}

static void* sc_GetISteamGameServerStats(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_gameserver_stats;
}

static void* sc_GetISteamApps(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_apps;
}

static void* sc_GetISteamNetworking(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_networking;
}

static void* sc_GetISteamRemoteStorage(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_remote_storage;
}

static void* sc_GetISteamScreenshots(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_screenshots;
}

static void* sc_GetISteamHTTP(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_http;
}

static void* sc_GetISteamController(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_controller;
}

static void* sc_GetISteamUGC(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_ugc;
}

static void* sc_GetISteamMusic(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_music;
}

static void* sc_GetISteamHTMLSurface(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_html_surface;
}

static void* sc_GetISteamInventory(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_inventory;
}

static void* sc_GetISteamVideo(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_video;
}

static void* sc_GetISteamParentalSettings(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_parental;
}

static void* sc_GetISteamInput(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_input;
}

static void* sc_GetISteamParties(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_parties;
}

static void* sc_GetISteamRemotePlay(void* self, i32 u, i32 p, const char* ver)
{
    (void)self;
    (void)u;
    (void)p;
    (void)ver;
    return &g_obj_remote_play;
}

static steam_bool sc_BShutdownIfAllPipesClosed(void* self)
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
    (void*)steam_vstub_zero,               /* 7: SetLocalIPBinding */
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
    (void*)steam_vstub_zero,               /* 19: GetISteamGameSearch */
    (void*)steam_vstub_zero,               /* 20: RunFrame */
    (void*)steam_vstub_zero,               /* 21: GetIPCCallCount */
    (void*)steam_vstub_zero,               /* 22: SetWarningMessageHook */
    (void*)sc_BShutdownIfAllPipesClosed,   /* 23 */
    (void*)sc_GetISteamHTTP,               /* 24 */
    (void*)steam_vstub_zero,               /* 25: DEPRECATED_GetISteamUnifiedMessages */
    (void*)sc_GetISteamController,         /* 26 */
    (void*)sc_GetISteamUGC,                /* 27 */
    (void*)sc_GetISteamApps,               /* 28: GetISteamAppList */
    (void*)sc_GetISteamMusic,              /* 29 */
    (void*)sc_GetISteamMusic,              /* 30: GetISteamMusicRemote */
    (void*)sc_GetISteamHTMLSurface,        /* 31 */
    (void*)steam_vstub_zero,               /* 32: DEPRECATED_Set_SteamAPI_CPostAPIResultInProcess */
    (void*)steam_vstub_zero,               /* 33: DEPRECATED_Remove_SteamAPI_CPostAPIResultInProcess */
    (void*)steam_vstub_zero,               /* 34: Set_SteamAPI_CCheckCallbackRegisteredInProcess */
    (void*)sc_GetISteamInventory,          /* 35 */
    (void*)sc_GetISteamVideo,              /* 36 */
    (void*)sc_GetISteamParentalSettings,   /* 37 */
    (void*)sc_GetISteamInput,              /* 38 */
    (void*)sc_GetISteamParties,            /* 39 */
    (void*)sc_GetISteamRemotePlay,         /* 40 */
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
    (void*)steam_vstub_zero,
};
static struct
{
    void* const* vtbl;
} g_obj_client = {g_vtable_client};

static void* steam_lookup_interface(const char* ver)
{
    if (!ver)
        return &g_obj_client;
    if (steam_startswith(ver, "SteamClient"))
        return &g_obj_client;
    if (steam_startswith(ver, "SteamUser"))
        return &g_obj_user;
    if (steam_startswith(ver, "SteamFriends"))
        return &g_obj_friends;
    if (steam_startswith(ver, "SteamUtils"))
        return &g_obj_utils;
    if (steam_startswith(ver, "SteamMatchMakingServers"))
        return &g_obj_matchmaking_servers;
    if (steam_startswith(ver, "SteamMatchMaking"))
        return &g_obj_matchmaking;
    if (steam_startswith(ver, "STEAMUSERSTATS_INTERFACE_VERSION"))
        return &g_obj_userstats;
    if (steam_startswith(ver, "STEAMAPPS_INTERFACE_VERSION"))
        return &g_obj_apps;
    if (steam_startswith(ver, "SteamNetworkingSockets"))
        return &g_obj_net_sockets;
    if (steam_startswith(ver, "SteamNetworkingUtils"))
        return &g_obj_net_utils;
    if (steam_startswith(ver, "SteamNetworking"))
        return &g_obj_networking;
    if (steam_startswith(ver, "STEAMREMOTESTORAGE_INTERFACE_VERSION"))
        return &g_obj_remote_storage;
    if (steam_startswith(ver, "STEAMSCREENSHOTS_INTERFACE_VERSION"))
        return &g_obj_screenshots;
    if (steam_startswith(ver, "STEAMHTTP_INTERFACE_VERSION"))
        return &g_obj_http;
    if (steam_startswith(ver, "SteamController"))
        return &g_obj_controller;
    if (steam_startswith(ver, "STEAMUGC_INTERFACE_VERSION"))
        return &g_obj_ugc;
    if (steam_startswith(ver, "SteamInput"))
        return &g_obj_input;
    if (steam_startswith(ver, "STEAMINVENTORY_INTERFACE_VERSION"))
        return &g_obj_inventory;
    if (steam_startswith(ver, "SteamGameServerStats"))
        return &g_obj_gameserver_stats;
    if (steam_startswith(ver, "SteamGameServer"))
        return &g_obj_gameserver;
    if (steam_startswith(ver, "STEAMMUSIC_INTERFACE_VERSION"))
        return &g_obj_music;
    if (steam_startswith(ver, "STEAMVIDEO_INTERFACE_VERSION"))
        return &g_obj_video;
    if (steam_startswith(ver, "STEAMHTMLSURFACE_INTERFACE_VERSION"))
        return &g_obj_html_surface;
    if (steam_startswith(ver, "SteamParties"))
        return &g_obj_parties;
    if (steam_startswith(ver, "STEAMPARENTALSETTINGS_INTERFACE_VERSION"))
        return &g_obj_parental;
    if (steam_startswith(ver, "STEAMREMOTEPLAY_INTERFACE_VERSION"))
        return &g_obj_remote_play;
    return &g_obj_client;
}

/* ------------------------------------------------------------------
 * Public C Lifecycle & Callback Exports
 * ------------------------------------------------------------------ */

__declspec(dllexport) steam_bool SteamAPI_Init(void)
{
    steam_ensure_appid_loaded();
    if (!g_steam_initialized)
    {
        g_steam_initialized = 1;
        g_steam_init_ns = (u64)steam_sys0(18 /* SYS_NOW_NS */);
        ++g_steam_init_counter;
        (void)steam_sys1(46 /* SYS_DEBUG_PRINT */, (i64)(u64) "[steam_api64] SteamAPI_Init offline ready");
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

__declspec(dllexport) void SteamAPI_RunCallbacks(void)
{
    /* Offline clean-room mode: no IPC pipe callbacks pending. */
}

__declspec(dllexport) steam_bool SteamAPI_RestartAppIfNecessary(u32 unOwnAppID)
{
    if (unOwnAppID != 0u && g_steam_appid == 0u)
        g_steam_appid = unOwnAppID;
    return STEAM_FALSE; /* Already launched directly; do not relaunch. */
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

/* Public Steamworks SDK context-init block layout:
 *   [0] void (*pFn)(void* pCtx)
 *   [1] uintptr_t counter
 *   [2..] CSteamAPIContext payload */
__declspec(dllexport) void* SteamInternal_ContextInit(void* pContextInitData)
{
    if (!pContextInitData)
        return STEAM_NULL;
    u64* hdr = (u64*)pContextInitData;
    void* ctx = (void*)(hdr + 2);
    if (hdr[1] != g_steam_init_counter)
    {
        hdr[1] = g_steam_init_counter;
        if (hdr[0] != 0ULL)
        {
            void (*init_fn)(void*) = (void (*)(void*))hdr[0];
            init_fn(ctx);
        }
    }
    return ctx;
}

__declspec(dllexport) void* SteamInternal_CreateInterface(const char* ver)
{
    return steam_lookup_interface(ver);
}

__declspec(dllexport) void* SteamInternal_FindOrCreateUserInterface(i32 hSteamUser, const char* pszVersion)
{
    (void)hSteamUser;
    return steam_lookup_interface(pszVersion);
}

__declspec(dllexport) void* SteamInternal_FindOrCreateGameServerInterface(i32 hSteamUser, const char* pszVersion)
{
    (void)hSteamUser;
    return steam_lookup_interface(pszVersion);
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
 * Common SteamAPI_ISteam* Flat C Exports (Steamworks.NET / Unreal)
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
    return sinput_Init(self, STEAM_FALSE);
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
