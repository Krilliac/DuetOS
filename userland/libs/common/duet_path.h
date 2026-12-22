/*
 * userland/libs/common/duet_path.h
 *
 * Bounded Win32 path joining for shlwapi.dll (x64 and i386) and kernel32.dll's
 * duplicate exports. The PathCombine / PathAppend / PathCanonicalize contract takes a MAX_PATH buffer and no size, so
 * the DLL is the only place the limit can be enforced. Freestanding, no state.
 * Every output buffer here holds DUET_MAX_PATH units and is never written past.
 * Answers follow Windows 11's shlwapi, where only '\' separates segments.
 * Known differences (found by comparing; there may be more):
 *  - ".." never makes a relative path a rooted one: "a\..\x" is "x" (Windows
 *    "\x"), and a UNC path keeps its server name;
 *  - dot segments right after a bare drive are dropped: "C:..\x" and "C:.\x"
 *    are "C:x" (Windows keeps them; the first then names another folder);
 *  - "\\?\C:\..\b" is "\\?\b", without its drive (Windows "C:\b");
 *  - a base that ends in '/' gets no '\' before the tail: "C:/a/" and "b" give
 *    "C:/a/b" (Windows "C:/a/\b");
 *  - a source of DUET_MAX_PATH or more characters is refused, also when the
 *    result would fit;
 *  - a rooted tail on a base without a root is the tail (Windows fails);
 *  - a bare "C:" stays as it is (Windows "C:\");
 *  - a trailing '.' in a name stays (Windows drops it);
 *  - '/' ends an extension, so "C:/x.y/z" has none (Windows says ".y/z").
 */
#pragma once

#define DUET_MAX_PATH 260

typedef unsigned short duet_wc;

/* Length of s, or `cap` when it has no terminator within cap units. */
static inline unsigned duet_path_len(const duet_wc* s, unsigned cap)
{
    unsigned n = 0;
    while (n < cap && s && s[n])
        ++n;
    return n;
}

static inline int duet_path_has_drive(const duet_wc* s)
{
    return s[0] && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':';
}

static inline int duet_path_is_unc(const duet_wc* s)
{
    return s[0] == '\\' && s[1] == '\\';
}

/* Units ".." can never remove: "C:\", "\\server\", or a leading "\". */
static inline unsigned duet_path_root_len(const duet_wc* s)
{
    if (duet_path_has_drive(s))
        return s[2] == '\\' ? 3u : 2u;
    if (duet_path_is_unc(s))
    {
        unsigned i = 2;
        while (s[i] && s[i] != '\\')
            ++i;
        return s[i] ? i + 1u : i;
    }
    return s[0] == '\\' ? 1u : 0u;
}

/* Collapse "." and ".." segments of src into out. 0 (out empty) when the result
 * does not fit. out must not overlap src. */
static inline int duet_path_canon(duet_wc* out, const duet_wc* src)
{
    const unsigned root = duet_path_root_len(src);
    unsigned o = 0;
    unsigned i = 0;
    if (root >= DUET_MAX_PATH)
    {
        out[0] = 0;
        return 0;
    }
    for (; o < root; ++o, ++i)
        out[o] = src[o];
    int dotted = 0;
    while (src[i])
    {
        unsigned j = i;
        while (src[j] && src[j] != '\\')
            ++j;
        const unsigned seg = j - i;
        const int has_sep = src[j] == '\\';
        const int one_dot = seg == 1u && src[i] == '.';
        const int two_dots = seg == 2u && src[i] == '.' && src[i + 1u] == '.';
        dotted = (one_dot || two_dots) && !has_sep;
        if (two_dots)
        {
            if (o > root && out[o - 1u] == '\\')
                --o;
            while (o > root && out[o - 1u] != '\\')
                --o;
        }
        else if (!one_dot)
        {
            if (seg + (has_sep ? 1u : 0u) >= DUET_MAX_PATH - o)
            {
                out[0] = 0;
                return 0;
            }
            for (unsigned k = i; k < j; ++k)
                out[o++] = src[k];
            if (has_sep)
                out[o++] = '\\';
        }
        i = has_sep ? j + 1u : j;
    }
    /* A final "." or ".." takes the separator before it along; in "..\" the
     * separator after it belongs to the answer and stays. */
    if (dotted && o > root && out[o - 1u] == '\\')
        --o;
    if (o == 0u)
        out[o++] = '\\';
    out[o] = 0;
    return 1;
}

/* PathCombine: join base and tail, then canonicalise. A drive-qualified or UNC
 * tail replaces base; a rooted tail keeps base's drive or share. out may alias
 * either input. 0 (out empty) when it does not fit. */
static inline int duet_path_combine(duet_wc* out, const duet_wc* base, const duet_wc* tail)
{
    const unsigned bl = duet_path_len(base, DUET_MAX_PATH);
    const unsigned tl = duet_path_len(tail, DUET_MAX_PATH);
    duet_wc joined[2 * DUET_MAX_PATH + 2];
    duet_wc result[DUET_MAX_PATH];
    unsigned n = 0;
    if (bl >= DUET_MAX_PATH || tl >= DUET_MAX_PATH)
    {
        out[0] = 0;
        return 0;
    }
    if (tl != 0u && (duet_path_has_drive(tail) || duet_path_is_unc(tail)))
    {
        /* tail alone */
    }
    else if (tl != 0u && tail[0] == '\\')
    {
        unsigned keep = 0;
        if (bl != 0u && duet_path_has_drive(base))
            keep = 2u;
        else if (bl != 0u && duet_path_is_unc(base))
        {
            unsigned seps = 0;
            for (keep = 2u; keep < bl; ++keep)
                if (base[keep] == '\\' && ++seps == 2u)
                    break;
            /* "\\srv\": the tail brings its own separator. */
            if (keep == bl && keep > 2u && base[keep - 1u] == '\\')
                --keep;
        }
        for (; n < keep; ++n)
            joined[n] = base[n];
    }
    else
    {
        for (; n < bl; ++n)
            joined[n] = base[n];
        if (n != 0u && tl != 0u && joined[n - 1u] != '\\' && joined[n - 1u] != '/')
            joined[n++] = '\\';
    }
    for (unsigned i = 0; i < tl; ++i)
        joined[n++] = tail[i];
    joined[n] = 0;
    const int ok = duet_path_canon(result, joined);
    for (unsigned i = 0; i < DUET_MAX_PATH; ++i)
    {
        out[i] = ok ? result[i] : 0;
        if (out[i] == 0)
            break;
    }
    return ok;
}

/* PathAppend: like PathCombine(path, path, more), except that leading separators
 * of a non-UNC `more` are dropped instead of rooting it. */
static inline int duet_path_append(duet_wc* path, const duet_wc* more)
{
    if (!duet_path_is_unc(more))
        while (more[0] == '\\')
            ++more;
    return duet_path_combine(path, path, more);
}

/* Index of the '.' that starts the extension of the n-unit path s, or n when it
 * has none. An extension holds no space and no separator. */
static inline unsigned duet_path_ext_at(const duet_wc* s, unsigned n)
{
    unsigned at = n;
    for (unsigned i = 0; i < n; ++i)
    {
        if (s[i] == '.')
            at = i;
        else if (s[i] == '\\' || s[i] == '/' || s[i] == ' ')
            at = n;
    }
    return at;
}

/* PathRenameExtension: replace path's extension (or add one) with ext. 0, path
 * untouched, when the result does not fit. */
static inline int duet_path_rename_ext(duet_wc* path, const duet_wc* ext)
{
    unsigned n = 0;
    while (path[n])
        ++n;
    const unsigned trim = duet_path_ext_at(path, n);
    const unsigned len = duet_path_len(ext, DUET_MAX_PATH);
    if (trim >= DUET_MAX_PATH || len >= DUET_MAX_PATH - trim)
        return 0;
    for (unsigned k = 0; k < len; ++k)
        path[trim + k] = ext[k];
    path[trim + len] = 0;
    return 1;
}
