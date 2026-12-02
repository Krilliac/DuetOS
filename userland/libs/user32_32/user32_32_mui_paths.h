/*
 * userland/libs/user32_32/user32_32_mui_paths.h
 *
 * Pure freestanding candidate-path builder for PE32 `.mui` satellite
 * resource DLLs (e.g. `winver.exe` -> `/disk/0/en-US/winver.exe.mui`).
 * No syscalls, no globals, no allocation — included by both
 * `user32_32_mui.c` and `kernel32_32_resource.c` as well as hosted
 * unit tests (`tests/host/test_jit_wx_steam_mui.cpp`).
 */

#ifndef DUETOS_USER32_32_MUI_PATHS_H
#define DUETOS_USER32_32_MUI_PATHS_H

#define DUET32_MUI_MAX_CANDIDATES 6u
#define DUET32_MUI_PATH_CAP 128u

static inline int duet32_mui_append(char* dst, unsigned cap, unsigned* pos, const char* s)
{
    if (!dst || !pos || !s)
        return 0;
    unsigned k = *pos;
    for (unsigned i = 0; s[i] != '\0'; ++i)
    {
        if (k + 1u >= cap)
            return 0;
        dst[k++] = s[i];
    }
    dst[k] = '\0';
    *pos = k;
    return 1;
}

static inline int duet32_mui_append_n(char* dst, unsigned cap, unsigned* pos, const char* s, unsigned n)
{
    if (!dst || !pos || !s)
        return 0;
    unsigned k = *pos;
    for (unsigned i = 0; i < n; ++i)
    {
        if (k + 1u >= cap)
            return 0;
        dst[k++] = s[i];
    }
    dst[k] = '\0';
    *pos = k;
    return 1;
}

static inline int duet32_mui_has_dotdot(const char* s)
{
    if (!s)
        return 1;
    for (unsigned i = 0; s[i] != '\0'; ++i)
    {
        if (s[i] == '.' && s[i + 1] == '.')
            return 1;
    }
    return 0;
}

/*
 * Build ordered `.mui` satellite lookup paths for an executable path
 * (`argv0`). Rejects null/empty strings and any `..` path traversal.
 *
 * Output order (deduplicated against `/disk/0`):
 *   1. `<dir>/<leaf>.mui`       (only if argv0 sits in a subdir of `/disk/0/...`)
 *   2. `<dir>/en-US/<leaf>.mui` (only if argv0 sits in a subdir of `/disk/0/...`)
 *   3. `/disk/0/<leaf>.mui`
 *   4. `/disk/0/en-US/<leaf>.mui`
 *   5. `/disk/0/<stem>.MUI`     (8.3 stem fallback, e.g. WINVER.MUI)
 *   6. `/disk/0/en-US/<stem>.mui`
 *
 * Returns the number of populated candidates (0..DUET32_MUI_MAX_CANDIDATES).
 */
static inline unsigned Duet32BuildMuiCandidatePaths(const char* argv0,
                                                    char out[DUET32_MUI_MAX_CANDIDATES][DUET32_MUI_PATH_CAP])
{
    if (!argv0 || !out || argv0[0] == '\0')
        return 0u;

    /* Trim surrounding quotes / trailing command-line arguments if caller
     * fell back to a raw command-line buffer. */
    char clean[128];
    unsigned clen = 0u;
    unsigned src_i = 0u;
    int quoted = 0;
    while (argv0[src_i] == ' ' || argv0[src_i] == '\t')
        ++src_i;
    if (argv0[src_i] == '"')
    {
        quoted = 1;
        ++src_i;
    }
    while (argv0[src_i] != '\0' && clen + 1u < (unsigned)sizeof(clean))
    {
        char ch = argv0[src_i++];
        if (quoted && ch == '"')
            break;
        if (!quoted && (ch == ' ' || ch == '\t'))
            break;
        clean[clen++] = (ch == '\\') ? '/' : ch;
    }
    clean[clen] = '\0';
    if (clen == 0u || duet32_mui_has_dotdot(clean))
        return 0u;

    /* Split clean into optional directory and leaf basename. */
    unsigned leaf_start = 0u;
    for (unsigned i = 0u; i < clen; ++i)
    {
        if (clean[i] == '/' || clean[i] == ':')
            leaf_start = i + 1u;
    }
    const char* leaf = clean + leaf_start;
    unsigned leaf_len = clen - leaf_start;
    if (leaf_len == 0u || leaf_len > 60u)
        return 0u;

    /* Optional subdirectory under /disk/0/... (or X:/...). */
    char dir[80];
    unsigned dir_len = 0u;
    dir[0] = '\0';
    if (leaf_start > 1u)
    {
        unsigned raw_dir_len = leaf_start - 1u;
        if (clean[0] == '/' && clean[1] == 'd' && clean[2] == 'i' && clean[3] == 's' && clean[4] == 'k' &&
            clean[5] == '/' && clean[6] == '0' && clean[7] == '/' && raw_dir_len > 7u &&
            raw_dir_len < (unsigned)sizeof(dir))
        {
            for (unsigned i = 0u; i < raw_dir_len; ++i)
                dir[i] = clean[i];
            dir[raw_dir_len] = '\0';
            dir_len = raw_dir_len;
        }
        else if ((clean[0] == 'X' || clean[0] == 'x') && clean[1] == ':' && clean[2] == '/' && raw_dir_len > 2u &&
                 raw_dir_len + 5u < (unsigned)sizeof(dir))
        {
            unsigned pos = 0u;
            if (duet32_mui_append(dir, (unsigned)sizeof(dir), &pos, "/disk/0") &&
                duet32_mui_append_n(dir, (unsigned)sizeof(dir), &pos, clean + 2u, raw_dir_len - 2u))
            {
                dir_len = pos;
            }
        }
    }

    unsigned stem_len = 0u;
    while (stem_len < leaf_len && leaf[stem_len] != '.')
        ++stem_len;

    unsigned count = 0u;
    if (dir_len > 0u)
    {
        unsigned pos = 0u;
        if (duet32_mui_append_n(out[count], DUET32_MUI_PATH_CAP, &pos, dir, dir_len) &&
            duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, "/") &&
            duet32_mui_append_n(out[count], DUET32_MUI_PATH_CAP, &pos, leaf, leaf_len) &&
            duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, ".mui"))
            ++count;

        pos = 0u;
        if (count < DUET32_MUI_MAX_CANDIDATES &&
            duet32_mui_append_n(out[count], DUET32_MUI_PATH_CAP, &pos, dir, dir_len) &&
            duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, "/en-US/") &&
            duet32_mui_append_n(out[count], DUET32_MUI_PATH_CAP, &pos, leaf, leaf_len) &&
            duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, ".mui"))
            ++count;
    }

    /* /disk/0/<leaf>.mui */
    if (count < DUET32_MUI_MAX_CANDIDATES)
    {
        unsigned pos = 0u;
        if (duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, "/disk/0/") &&
            duet32_mui_append_n(out[count], DUET32_MUI_PATH_CAP, &pos, leaf, leaf_len) &&
            duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, ".mui"))
            ++count;
    }

    /* /disk/0/en-US/<leaf>.mui */
    if (count < DUET32_MUI_MAX_CANDIDATES)
    {
        unsigned pos = 0u;
        if (duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, "/disk/0/en-US/") &&
            duet32_mui_append_n(out[count], DUET32_MUI_PATH_CAP, &pos, leaf, leaf_len) &&
            duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, ".mui"))
            ++count;
    }

    /* /disk/0/<stem>.MUI (8.3 stem fallback) */
    if (count < DUET32_MUI_MAX_CANDIDATES && stem_len > 0u)
    {
        unsigned pos = 0u;
        if (duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, "/disk/0/") &&
            duet32_mui_append_n(out[count], DUET32_MUI_PATH_CAP, &pos, leaf, stem_len) &&
            duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, ".MUI"))
            ++count;
    }

    /* /disk/0/en-US/<stem>.mui */
    if (count < DUET32_MUI_MAX_CANDIDATES && stem_len > 0u && stem_len < leaf_len)
    {
        unsigned pos = 0u;
        if (duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, "/disk/0/en-US/") &&
            duet32_mui_append_n(out[count], DUET32_MUI_PATH_CAP, &pos, leaf, stem_len) &&
            duet32_mui_append(out[count], DUET32_MUI_PATH_CAP, &pos, ".mui"))
            ++count;
    }

    return count;
}

#endif /* DUETOS_USER32_32_MUI_PATHS_H */
