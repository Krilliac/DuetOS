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
 * Map a Steam Cloud relative filename (`rel_name`) into a safe flat
 * FAT32 path under `/disk/0/steam_cloud/`.
 *
 * Security / robustness rules:
 *   - Rejects null, empty, leading `/` or `\`, any `..` substring,
 *     drive colons (`:`), and control bytes (< 0x20 or 0x7F).
 *   - Flattens internal path separators (`/`, `\`) into `_` so nested
 *     save names (e.g. `saves/slot1.dat`) store cleanly in the single
 *     `/disk/0/steam_cloud/` directory without requiring recursive mkdir.
 *   - Returns length written (excluding NUL), or 0 on rejection / small cap.
 */
static inline unsigned int DuetSteamSanitizeCloudPath(const char* rel_name, char* out, unsigned int cap)
{
    static const char kPrefix[] = "/disk/0/steam_cloud/";
    const unsigned int kPrefixLen = 20u;

    if (!rel_name || !out || rel_name[0] == '\0' || cap <= kPrefixLen + 1u)
        return 0u;
    if (rel_name[0] == '/' || rel_name[0] == '\\')
        return 0u;

    unsigned int pos = 0u;
    for (; pos < kPrefixLen; ++pos)
        out[pos] = kPrefix[pos];

    int has_alnum = 0;
    for (unsigned int i = 0u; rel_name[i] != '\0'; ++i)
    {
        unsigned char c = (unsigned char)rel_name[i];
        if (c < 0x20u || c == 0x7Fu || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
            return 0u;
        if (c == '.' && rel_name[i + 1u] == '.')
            return 0u;
        char mapped = (c == '/' || c == '\\') ? '_' : (char)c;
        if (pos + 1u >= cap)
            return 0u;
        out[pos++] = mapped;
        if (mapped != '_' && mapped != '.')
            has_alnum = 1;
    }

    if (!has_alnum)
        return 0u;

    out[pos] = '\0';
    return pos;
}

#endif /* DUETOS_STEAM_APPID_PARSE_H */
