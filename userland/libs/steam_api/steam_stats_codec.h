/*
 * userland/libs/steam_api/steam_stats_codec.h
 *
 * Freestanding binary codec for persisting Steam UserStats (stats and
 * achievements) under `/disk/0/steam_cloud/stats_<appid>.bin`.
 * Shared by both `steam_api64.dll` and `steam_api.dll`.
 *
 * Wire format (little-endian):
 *   Header (16 bytes):
 *     [0..3]   magic "DSTM"
 *     [4..7]   version = 1u
 *     [8..9]   stat_count (u16)
 *     [10..11] ach_count (u16)
 *     [12..15] FNV-1a 32-bit checksum over bytes [16..total)
 *   Stat record (72 bytes each):
 *     [0]      is_float (0 or 1)
 *     [1..3]   reserved (0)
 *     [4..7]   value bits (i32 or IEEE-754 float)
 *     [8..71]  NUL-padded stat name
 *   Achievement record (72 bytes each):
 *     [0]      unlocked (0 or 1)
 *     [1..3]   reserved (0)
 *     [4..7]   unlock_time (u32)
 *     [8..71]  NUL-padded achievement name
 */

#ifndef DUETOS_STEAM_STATS_CODEC_H
#define DUETOS_STEAM_STATS_CODEC_H

#define DUET_STEAM_MAX_STATS 32u
#define DUET_STEAM_MAX_ACHS 64u
#define DUET_STEAM_STATS_HEADER_SIZE 16u
#define DUET_STEAM_STATS_REC_SIZE 72u
#define DUET_STEAM_STATS_BUF_CAP 8192u

struct SteamStatSlot
{
    int in_use;
    int is_float;
    int ival;
    float fval;
    char name[64];
};

struct SteamAchSlot
{
    int in_use;
    unsigned char unlocked;
    unsigned int unlock_time;
    char name[64];
};

static inline void duet_steam_put_u16_le(unsigned char* p, unsigned short v)
{
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
}

static inline unsigned short duet_steam_get_u16_le(const unsigned char* p)
{
    return (unsigned short)((unsigned int)p[0] | ((unsigned int)p[1] << 8));
}

static inline void duet_steam_put_u32_le(unsigned char* p, unsigned int v)
{
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
    p[2] = (unsigned char)((v >> 16) & 0xFFu);
    p[3] = (unsigned char)((v >> 24) & 0xFFu);
}

static inline unsigned int duet_steam_get_u32_le(const unsigned char* p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

static inline unsigned int duet_steam_fnv1a32(const unsigned char* data, unsigned int len)
{
    unsigned int h = 2166136261u;
    for (unsigned int i = 0u; i < len; ++i)
    {
        h ^= (unsigned int)data[i];
        h *= 16777619u;
    }
    return h;
}

static inline unsigned int DuetSteamBuildStatsPath(unsigned int appid, char* out, unsigned int cap)
{
    static const char kPfx[] = "/disk/0/steam_cloud/stats_";
    static const char kSfx[] = ".bin";
    const unsigned int pfx_len = 26u;
    const unsigned int sfx_len = 4u;
    char digits[12];
    unsigned int dlen = 0u;
    unsigned int v = appid;
    if (v == 0u)
    {
        digits[dlen++] = '0';
    }
    else
    {
        while (v != 0u && dlen < (unsigned int)sizeof(digits))
        {
            digits[dlen++] = (char)('0' + (v % 10u));
            v /= 10u;
        }
    }
    if (!out || pfx_len + dlen + sfx_len + 1u > cap)
        return 0u;
    unsigned int pos = 0u;
    for (unsigned int i = 0u; i < pfx_len; ++i)
        out[pos++] = kPfx[i];
    for (unsigned int i = 0u; i < dlen; ++i)
        out[pos++] = digits[dlen - 1u - i];
    for (unsigned int i = 0u; i < sfx_len; ++i)
        out[pos++] = kSfx[i];
    out[pos] = '\0';
    return pos;
}

static inline unsigned int DuetSteamEncodeStats(const struct SteamStatSlot* stats, unsigned int max_stats,
                                                const struct SteamAchSlot* achs, unsigned int max_achs,
                                                unsigned char* out, unsigned int cap)
{
    if (!out || cap < DUET_STEAM_STATS_HEADER_SIZE)
        return 0u;

    unsigned short n_stats = 0u;
    unsigned short n_achs = 0u;
    for (unsigned int i = 0u; i < max_stats; ++i)
        if (stats[i].in_use)
            ++n_stats;
    for (unsigned int i = 0u; i < max_achs; ++i)
        if (achs[i].in_use)
            ++n_achs;

    const unsigned int total =
        DUET_STEAM_STATS_HEADER_SIZE + ((unsigned int)n_stats + (unsigned int)n_achs) * DUET_STEAM_STATS_REC_SIZE;
    if (total > cap)
        return 0u;

    unsigned int pos = DUET_STEAM_STATS_HEADER_SIZE;
    for (unsigned int i = 0u; i < max_stats; ++i)
    {
        if (!stats[i].in_use)
            continue;
        unsigned char* r = out + pos;
        for (unsigned int k = 0u; k < DUET_STEAM_STATS_REC_SIZE; ++k)
            r[k] = 0u;
        r[0] = stats[i].is_float ? 1u : 0u;
        unsigned int bits = 0u;
        if (stats[i].is_float)
        {
            union
            {
                float f;
                unsigned int u;
            } cvt;
            cvt.f = stats[i].fval;
            bits = cvt.u;
        }
        else
        {
            bits = (unsigned int)stats[i].ival;
        }
        duet_steam_put_u32_le(r + 4, bits);
        for (unsigned int k = 0u; k < 63u && stats[i].name[k] != '\0'; ++k)
            r[8u + k] = (unsigned char)stats[i].name[k];
        pos += DUET_STEAM_STATS_REC_SIZE;
    }

    for (unsigned int i = 0u; i < max_achs; ++i)
    {
        if (!achs[i].in_use)
            continue;
        unsigned char* r = out + pos;
        for (unsigned int k = 0u; k < DUET_STEAM_STATS_REC_SIZE; ++k)
            r[k] = 0u;
        r[0] = achs[i].unlocked ? 1u : 0u;
        duet_steam_put_u32_le(r + 4, achs[i].unlock_time);
        for (unsigned int k = 0u; k < 63u && achs[i].name[k] != '\0'; ++k)
            r[8u + k] = (unsigned char)achs[i].name[k];
        pos += DUET_STEAM_STATS_REC_SIZE;
    }

    out[0] = 'D';
    out[1] = 'S';
    out[2] = 'T';
    out[3] = 'M';
    duet_steam_put_u32_le(out + 4, 1u);
    duet_steam_put_u16_le(out + 8, n_stats);
    duet_steam_put_u16_le(out + 10, n_achs);
    const unsigned int crc = duet_steam_fnv1a32(out + DUET_STEAM_STATS_HEADER_SIZE, pos - DUET_STEAM_STATS_HEADER_SIZE);
    duet_steam_put_u32_le(out + 12, crc);
    return pos;
}

static inline int DuetSteamDecodeStats(const unsigned char* buf, unsigned int len, struct SteamStatSlot* stats,
                                       unsigned int max_stats, struct SteamAchSlot* achs, unsigned int max_achs)
{
    if (!buf || len < DUET_STEAM_STATS_HEADER_SIZE)
        return 0;
    if (buf[0] != 'D' || buf[1] != 'S' || buf[2] != 'T' || buf[3] != 'M')
        return 0;
    if (duet_steam_get_u32_le(buf + 4) != 1u)
        return 0;
    const unsigned int n_stats = (unsigned int)duet_steam_get_u16_le(buf + 8);
    const unsigned int n_achs = (unsigned int)duet_steam_get_u16_le(buf + 10);
    if (n_stats > max_stats || n_achs > max_achs)
        return 0;
    const unsigned int need = DUET_STEAM_STATS_HEADER_SIZE + (n_stats + n_achs) * DUET_STEAM_STATS_REC_SIZE;
    if (len != need)
        return 0;
    const unsigned int want_crc = duet_steam_get_u32_le(buf + 12);
    const unsigned int got_crc =
        duet_steam_fnv1a32(buf + DUET_STEAM_STATS_HEADER_SIZE, len - DUET_STEAM_STATS_HEADER_SIZE);
    if (want_crc != got_crc)
        return 0;

    for (unsigned int i = 0u; i < max_stats; ++i)
    {
        stats[i].in_use = 0;
        stats[i].is_float = 0;
        stats[i].ival = 0;
        stats[i].fval = 0.0f;
        stats[i].name[0] = '\0';
    }
    for (unsigned int i = 0u; i < max_achs; ++i)
    {
        achs[i].in_use = 0;
        achs[i].unlocked = 0u;
        achs[i].unlock_time = 0u;
        achs[i].name[0] = '\0';
    }

    unsigned int pos = DUET_STEAM_STATS_HEADER_SIZE;
    for (unsigned int i = 0u; i < n_stats; ++i)
    {
        const unsigned char* r = buf + pos;
        stats[i].in_use = 1;
        stats[i].is_float = (r[0] != 0u) ? 1 : 0;
        const unsigned int bits = duet_steam_get_u32_le(r + 4);
        if (stats[i].is_float)
        {
            union
            {
                float f;
                unsigned int u;
            } cvt;
            cvt.u = bits;
            stats[i].fval = cvt.f;
            stats[i].ival = 0;
        }
        else
        {
            stats[i].ival = (int)bits;
            stats[i].fval = 0.0f;
        }
        unsigned int k = 0u;
        for (; k < 63u && r[8u + k] != 0u; ++k)
            stats[i].name[k] = (char)r[8u + k];
        stats[i].name[k] = '\0';
        pos += DUET_STEAM_STATS_REC_SIZE;
    }

    for (unsigned int i = 0u; i < n_achs; ++i)
    {
        const unsigned char* r = buf + pos;
        achs[i].in_use = 1;
        achs[i].unlocked = (r[0] != 0u) ? 1u : 0u;
        achs[i].unlock_time = duet_steam_get_u32_le(r + 4);
        unsigned int k = 0u;
        for (; k < 63u && r[8u + k] != 0u; ++k)
            achs[i].name[k] = (char)r[8u + k];
        achs[i].name[k] = '\0';
        pos += DUET_STEAM_STATS_REC_SIZE;
    }
    return 1;
}

#endif /* DUETOS_STEAM_STATS_CODEC_H */
