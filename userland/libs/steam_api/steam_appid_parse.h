/*
 * userland/libs/steam_api/steam_appid_parse.h
 *
 * Pure freestanding helpers shared by `steam_api64.dll`, `steam_api.dll`,
 * and hosted unit tests (`tests/host/test_jit_wx_steam_mui.cpp`):
 *   - `DuetSteamParseAppIdText`: parse `steam_appid.txt` decimal AppID.
 *   - `DuetSteamSanitizeCloudPath`: map a Steam Cloud relative filename
 *     onto `/disk/0/steam_cloud/<sanitized>`, rejecting traversal (`..`),
 *     drive letters, control bytes, and empty/overlong names.
 *
 * Strictly clean-room; no syscalls, no globals, no allocation.
 */

#ifndef DUETOS_STEAM_APPID_PARSE_H
#define DUETOS_STEAM_APPID_PARSE_H

/*
 * Parse a positive decimal uint32 Steam AppID from `buf[0..len)`.
 * Skips an optional UTF-8 BOM (EF BB BF) and leading/trailing ASCII
 * whitespace (space, tab, CR, LF). Rejects 0, signs, non-digits,
 * overflow beyond 0xFFFFFFFFu, and empty buffers by returning 0u.
 */
static inline unsigned int DuetSteamParseAppIdText(const char* buf, unsigned int len)
{
    if (!buf || len == 0u)
        return 0u;

    unsigned int i = 0u;
    if (len >= 3u && (unsigned char)buf[0] == 0xEFu && (unsigned char)buf[1] == 0xBBu && (unsigned char)buf[2] == 0xBFu)
        i = 3u;

    while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n'))
        ++i;

    if (i >= len || buf[i] < '0' || buf[i] > '9')
        return 0u;

    unsigned long long acc = 0ULL;
    while (i < len && buf[i] >= '0' && buf[i] <= '9')
    {
        acc = acc * 10ULL + (unsigned long long)(buf[i] - '0');
        if (acc > 0xFFFFFFFFULL)
            return 0u;
        ++i;
    }

    while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n' || buf[i] == '\0'))
        ++i;

    if (i < len)
        return 0u;
    return (unsigned int)acc;
}

/*
 * Injective `%`-encoder for a validated Steam Cloud relative filename.
 *
 * Security / robustness rules:
 *   - Rejects null, empty, leading `/` or `\`, any `..` substring,
 *     drive colons (`:`), FAT32-illegal punctuation, and control bytes.
 *   - Encodes `%` -> `%25`, `/` -> `%2F`, `\` -> `%5C` so nested paths
 *     flatten cleanly into `/disk/0/steam_cloud/` WITHOUT colliding with
 *     literal underscores (e.g. `a/b.sav` vs `a_b.sav`).
 *   - Fails closed (writes NUL at out[0] and returns 0) on rejection or
 *     insufficient buffer capacity.
 */
static inline unsigned int duet_steam_append_encoded_rel(const char* rel_name, char* out, unsigned int pos,
                                                         unsigned int cap)
{
    if (!rel_name || !out || rel_name[0] == '\0' || pos + 1u >= cap)
    {
        if (out && cap > 0u)
            out[0] = '\0';
        return 0u;
    }
    if (rel_name[0] == '/' || rel_name[0] == '\\')
    {
        out[0] = '\0';
        return 0u;
    }

    int has_alnum = 0;
    for (unsigned int i = 0u; rel_name[i] != '\0'; ++i)
    {
        unsigned char c = (unsigned char)rel_name[i];
        if (c < 0x20u || c == 0x7Fu || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
        {
            out[0] = '\0';
            return 0u;
        }
        if (c == '.' && rel_name[i + 1u] == '.')
        {
            out[0] = '\0';
            return 0u;
        }
        if (c == '%' || c == '/' || c == '\\')
        {
            if (pos + 3u >= cap)
            {
                out[0] = '\0';
                return 0u;
            }
            out[pos++] = '%';
            if (c == '%')
            {
                out[pos++] = '2';
                out[pos++] = '5';
            }
            else if (c == '/')
            {
                out[pos++] = '2';
                out[pos++] = 'F';
            }
            else
            {
                out[pos++] = '5';
                out[pos++] = 'C';
            }
        }
        else
        {
            if (pos + 1u >= cap)
            {
                out[0] = '\0';
                return 0u;
            }
            out[pos++] = (char)c;
            if (c != '_' && c != '.')
                has_alnum = 1;
        }
    }

    if (!has_alnum)
    {
        out[0] = '\0';
        return 0u;
    }

    out[pos] = '\0';
    return pos;
}

static inline unsigned int DuetSteamSanitizeCloudPath(const char* rel_name, char* out, unsigned int cap)
{
    static const char kPrefix[] = "/disk/0/steam_cloud/";
    const unsigned int kPrefixLen = 20u;

    if (!rel_name || !out || rel_name[0] == '\0' || cap <= kPrefixLen + 1u)
        return 0u;

    unsigned int pos = 0u;
    for (; pos < kPrefixLen; ++pos)
        out[pos] = kPrefix[pos];
    return duet_steam_append_encoded_rel(rel_name, out, pos, cap);
}

/*
 * AppID-scoped variant mapping `rel_name` onto
 * `/disk/0/steam_cloud/<appid>_<encoded>` so saves from distinct titles
 * never share filenames.
 */
static inline unsigned int DuetSteamSanitizeCloudPathForApp(unsigned int appid, const char* rel_name, char* out,
                                                            unsigned int cap)
{
    static const char kPrefix[] = "/disk/0/steam_cloud/";
    const unsigned int kPrefixLen = 20u;

    if (!rel_name || !out || rel_name[0] == '\0' || cap <= kPrefixLen + 3u)
        return 0u;

    unsigned int pos = 0u;
    for (; pos < kPrefixLen; ++pos)
        out[pos] = kPrefix[pos];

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
    if (pos + dlen + 2u >= cap)
    {
        out[0] = '\0';
        return 0u;
    }
    for (unsigned int k = 0u; k < dlen; ++k)
        out[pos++] = digits[dlen - 1u - k];
    out[pos++] = '_';
    return duet_steam_append_encoded_rel(rel_name, out, pos, cap);
}

#endif /* DUETOS_STEAM_APPID_PARSE_H */
