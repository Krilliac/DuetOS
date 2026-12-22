#if !defined(DUETOS_VERIFY_VERSION_IMPL_ONLY) && !defined(DUETOS_WAVE25_HOST_TEST)
#include "../common/duet_handle_bands.h"
#include "kernel32_internal.h"
#include "createprocess_cmdline.h"
#include "kernel32_wpath.h"
#endif
#include "kernel32_fattr.h"

#ifndef DUETOS_VERIFY_VERSION_IMPL_ONLY
/* Case-insensitive ASCII DOS wildcard glob matcher for FindFirstFile /
 * FindNextFile. Iterative O(N*M) two-pointer backtracking (zero recursion,
 * O(1) stack):
 *   - '*' matches 0 or more characters
 *   - '?' matches any single character
 *   - empty pattern "" matches any non-null name (unfiltered walk)
 *   - "*.*" matches any non-empty name (including dotless names)
 *   - trailing ".*" matches names with or without an extension (e.g. "foo.*"
 *     matches both "foo" and "foo.txt")
 *   - trailing "*." matches names with no dot in the matched suffix */
static inline int duet_dos_glob_lower_a(char c)
{
    if (c >= 'A' && c <= 'Z')
        return (int)(unsigned char)(c + ('a' - 'A'));
    return (int)(unsigned char)c;
}

static inline int duet_win32_dos_glob_match(const char* pattern, const char* name)
{
    if (pattern == (const char*)0 || pattern[0] == '\0')
        return (name != (const char*)0) ? 1 : 0;
    if (name == (const char*)0)
        return 0;
    /* Win32 FindFirstFile DOS-glob semantics: "*.*" matches any non-empty
     * entry (including dotless directory names like "encodings"). */
    if (pattern[0] == '*' && pattern[1] == '.' && pattern[2] == '*' && pattern[3] == '\0')
        return name[0] != '\0' ? 1 : 0;

    const char* p = pattern;
    const char* n = name;
    const char* star_p = (const char*)0;
    const char* star_n = (const char*)0;

    while (*n != '\0')
    {
        if (*p == '*')
        {
            while (*p == '*')
                ++p;
            /* Trailing "*." matches iff remaining name contains no '.'. */
            if (p[0] == '.' && p[1] == '\0')
            {
                const char* scan = n;
                while (*scan != '\0' && *scan != '.')
                    ++scan;
                if (*scan == '\0')
                    return 1;
                if (star_p != (const char*)0)
                {
                    p = star_p;
                    ++star_n;
                    n = star_n;
                    continue;
                }
                return 0;
            }
            star_p = p;
            star_n = n;
            continue;
        }
        if (*p == '?' || (*p != '\0' && duet_dos_glob_lower_a(*p) == duet_dos_glob_lower_a(*n)))
        {
            ++p;
            ++n;
            continue;
        }
        if (star_p != (const char*)0)
        {
            p = star_p;
            ++star_n;
            n = star_n;
            continue;
        }
        return 0;
    }

    while (*p == '*')
        ++p;
    /* Win32 trailing ".*" or "." also matches end-of-name with no extension
     * (e.g. "foo.*" matches "foo", "foo." matches "foo"). */
    if (p[0] == '.' && p[1] == '*' && p[2] == '\0')
        return 1;
    if (p[0] == '.' && p[1] == '\0')
        return 1;
    return (*p == '\0') ? 1 : 0;
}
#endif /* !DUETOS_VERIFY_VERSION_IMPL_ONLY */

#if !defined(DUETOS_VERIFY_VERSION_IMPL_ONLY) && !defined(DUETOS_WAVE25_HOST_TEST)

/* ------------------------------------------------------------------
 * File system — Find*, Copy/Move/Delete, dir ops.
 * ------------------------------------------------------------------ */

/* SYS_DIR_OPEN  = 154,  rdi = const char* path. Returns handle on
 *                       success, -1 on miss / pool full.
 * SYS_DIR_NEXT  = 155,  rdi = HANDLE, rsi = struct
 *                       Win32DirEntryReport*. Returns 1 on success,
 *                       0 at end-of-iteration, -1 on bad handle.
 *
 * The Win32DirEntryReport struct is the kernel-side stable ABI:
 *   char name[64]; u32 attributes; u32 _pad; u64 size_bytes; u8 _r[16];
 * = 96 bytes total. The kernel32 thunks marshal this into the
 * caller's WIN32_FIND_DATA[A|W] (Win32 layout: WIN32_FIND_DATAW is
 * 592 bytes / WIN32_FIND_DATAA 320 bytes, starting with FILETIME * 3
 * + DWORD * 4 + name fields — see the struct + _Static_asserts below).
 *
 * FindFirstFile* + FindNextFile* both hand a 320/592-byte WIN32_FIND_DATA
 * to user code — we fill FILETIME / size DWORDs and cFileName from
 * report.name, filtering every entry against the normalized DOS wildcard
 * pattern (`*` and `?`, case-insensitive ASCII) via
 * `duet_win32_dos_glob_match`.
 *
 * Path translation: split the trailing glob leaf into `pattern_out`,
 * convert backslashes to forward slashes, and map drive prefixes into
 * the kernel's "/disk/<idx>" routing.
 */
struct Win32DirEntryReport_t
{
    char name[64];
    unsigned int attributes;
    unsigned int _pad;
    unsigned long long size_bytes;
    unsigned char _reserved[16];
};

/* WIN32_FIND_DATA shape — must match Microsoft's layout EXACTLY, or
 * a real PE (which reads <windows.h> field offsets) lands on the
 * wrong bytes. The FILETIME fields are TWO 4-byte DWORDs each
 * (`{DWORD dwLowDateTime; DWORD dwHighDateTime;}`), 4-byte aligned —
 * NOT an 8-byte-aligned `long long`. Using `long long` here inserted
 * 4 bytes of pad after `dwFileAttributes` to 8-align it, shifting
 * cFileName to offset 48 (Windows: 44) and the size DWORDs by 4. cmd
 * read cFileName at offset 44 → a malformed UTF-16 name → faulted in
 * its post-enumeration string handling. Keeping the FILETIMEs as
 * 4-byte-aligned DWORD pairs pins cFileName at offset 44 and
 * nFileSizeHigh/Low at 28/32, matching WIN32_FIND_DATAW byte-for-byte
 * (sizeof == 592). */
struct Win32FileTime_t
{
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};

struct Win32FindDataW_t
{
    DWORD dwFileAttributes;
    struct Win32FileTime_t ftCreationTime;
    struct Win32FileTime_t ftLastAccessTime;
    struct Win32FileTime_t ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD dwReserved0;
    DWORD dwReserved1;
    wchar_t16 cFileName[260];
    wchar_t16 cAlternateFileName[14];
};

/* Lock the Win32 layout at compile time — a future field edit that
 * reintroduces alignment pad (the bug this replaced) fails the build
 * instead of silently breaking every PE that enumerates a directory.
 * Windows: sizeof(WIN32_FIND_DATAW)==592, cFileName@44. */
_Static_assert(sizeof(struct Win32FindDataW_t) == 592, "WIN32_FIND_DATAW must match Microsoft layout (592 bytes)");
_Static_assert(__builtin_offsetof(struct Win32FindDataW_t, cFileName) == 44,
               "WIN32_FIND_DATAW.cFileName must be at offset 44");
_Static_assert(__builtin_offsetof(struct Win32FindDataW_t, nFileSizeHigh) == 28,
               "WIN32_FIND_DATAW.nFileSizeHigh must be at offset 28");

struct Win32FindDataA_t
{
    DWORD dwFileAttributes;
    struct Win32FileTime_t ftCreationTime;
    struct Win32FileTime_t ftLastAccessTime;
    struct Win32FileTime_t ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD dwReserved0;
    DWORD dwReserved1;
    char cFileName[260];
    char cAlternateFileName[14];
};

_Static_assert(sizeof(struct Win32FindDataA_t) == 320, "WIN32_FIND_DATAA must match Microsoft layout (320 bytes)");
_Static_assert(__builtin_offsetof(struct Win32FindDataA_t, cFileName) == 44,
               "WIN32_FIND_DATAA.cFileName must be at offset 44");

#ifndef DUETOS_K32_FS_HOST_TEST
static long long DirOpenSyscall(const char* path)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)154), "D"((long long)path) : "memory");
    return rv;
}

static long long DirNextSyscall(long long handle, void* report)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)155), "D"(handle), "S"((long long)report) : "memory");
    return rv;
}

static void k32_fs_sys_close(long long handle)
{
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)22), "D"(handle) : "memory");
}

static long long k32_fs_sys_unlink(const char* kpath, int len)
{
    long long status;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)143), /* SYS_FILE_UNLINK */
                       "D"((long long)kpath), "S"((long long)len)
                     : "memory");
    return status;
}

static long long k32_fs_sys_rename(const char* ksrc, int slen, const char* kdst, int dlen)
{
    long long status;
    register long long r10 __asm__("r10") = (long long)dlen;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)144), /* SYS_FILE_RENAME */
                       "D"((long long)ksrc), "S"((long long)slen), "d"((long long)kdst), "r"(r10)
                     : "memory");
    return status;
}

static long long k32_fs_sys_mkdir(const char* kpath, int len)
{
    long long st = -1;
    __asm__ volatile("int $0x80"
                     : "=a"(st)
                     : "a"((long long)180 /* SYS_FILE_MKDIR */), "D"((long long)kpath), "S"((long long)len)
                     : "memory");
    return st;
}
#endif

/* True iff `s` contains '*' or '?' before NUL — i.e. a Win32
 * filename glob pattern as opposed to a literal leaf. */
static int LeafIsGlob(const char* s)
{
    while (*s)
    {
        if (*s == '*' || *s == '?')
            return 1;
        ++s;
    }
    return 0;
}

/* Translate a Win32-shaped path prefix into the kernel's
 * "/disk/N" form.
 *
 *   - "\\?\" extended-length prefix is stripped (any depth of
 *     these is collapsed to plain).
 *   - "<letter>:" drive prefix is converted to /disk/<idx> where
 *     idx = uppercase(letter) - 'C' (so C: -> /disk/0, D: -> 1,
 *     E: -> 2, ...). Drive letters before C ('A' / 'B' — the
 *     classic floppy slots on real Windows) map to /disk/0 too;
 *     v0 doesn't expose floppies but the path still has to land
 *     somewhere usable.
 *   - Pure-relative paths and bare-leading-'\\' paths pass
 *     through with the backslash-to-slash conversion only.
 *
 * Returns the number of bytes consumed from `in` (always advances
 * past the drive-prefix if one was present) and writes the
 * canonicalised prefix (or "") to `out`. The caller continues
 * appending the remainder. */
static unsigned long Win32PathPrefixA(const char* in, char* out, unsigned long out_cap, unsigned long* out_written)
{
    *out_written = 0;
    if (out_cap == 0)
        return 0;
    out[0] = '\0';

    unsigned long ci = 0;

    /* Strip any number of repeated "\\?\" / "//?/" extended-
     * length prefixes (case-insensitive, separator-agnostic). */
    for (;;)
    {
        /* Keep the checks short-circuiting: preloading all four bytes reads
         * beyond the terminator for a one- to three-byte relative path. */
        if ((in[ci] == '\\' || in[ci] == '/') && (in[ci + 1] == '\\' || in[ci + 1] == '/') && in[ci + 2] == '?' &&
            (in[ci + 3] == '\\' || in[ci + 3] == '/'))
            ci += 4;
        else
            break;
    }

    /* Drive-letter prefix? */
    char letter = in[ci];
    if (((letter >= 'A' && letter <= 'Z') || (letter >= 'a' && letter <= 'z')) && in[ci + 1] == ':')
    {
        char upper = (letter >= 'a' && letter <= 'z') ? (char)(letter - 'a' + 'A') : letter;
        /* DuetOS advertises X:\ in GetCurrentDirectoryW / GetTempPathW /
         * GetModuleFileNameW as its primary system drive alias; map X: to
         * /disk/0 alongside C: (consistent with CreateFileA/W). */
        int idx = (upper < 'C' || upper == 'X') ? 0 : (upper - 'C');
        /* "/disk/<idx>" — single-digit suffices for our sane cap. */
        const char* prefix = "/disk/";
        unsigned long pi = 0;
        while (prefix[pi] && pi + 1 < out_cap)
        {
            out[pi] = prefix[pi];
            ++pi;
        }
        if (pi + 1 < out_cap)
        {
            if (idx >= 10)
            {
                /* 2-digit fallback for theoretical ZZ disks. */
                out[pi++] = (char)('0' + (idx / 10));
            }
            if (pi + 1 < out_cap)
                out[pi++] = (char)('0' + (idx % 10));
        }
        out[pi] = '\0';
        *out_written = pi;
        ci += 2; /* past the ':' — the next char is the separator
                  * that introduces the rest of the path. */
    }
    return ci;
}

int kernel32_path_has_dotdot(const char* s)
{
    if (s == (const char*)0)
        return 1;
    for (int i = 0; s[i] != '\0'; ++i)
    {
        const int at_seg = (i == 0 || s[i - 1] == '/' || s[i - 1] == '\\');
        if (at_seg && s[i] == '.' && s[i + 1] == '.' && (s[i + 2] == '\0' || s[i + 2] == '/' || s[i + 2] == '\\'))
            return 1;
    }
    return 0;
}

/* Collapse "." and ".." segments in-place on a forward-slash normalized path,
 * clamped at the immutable root ("/disk/<N>", "/", or relative root) so ".."
 * can never escape above the volume or filesystem root. Preserves "//./pipe/". */
int kernel32_collapse_dot_segments(char* path)
{
    if (path == (char*)0 || path[0] == '\0')
        return 0;
    if (path[0] == '/' && path[1] == '/' && path[2] == '.' && path[3] == '/' && path[4] == 'p' && path[5] == 'i' &&
        path[6] == 'p' && path[7] == 'e' && path[8] == '/')
    {
        int len = 0;
        while (path[len] != '\0')
            ++len;
        return len;
    }

    int root_len = 0;
    int anchored = 0;
    if (path[0] == '/' && path[1] == 'd' && path[2] == 'i' && path[3] == 's' && path[4] == 'k' && path[5] == '/' &&
        path[6] >= '0' && path[6] <= '9')
    {
        int k = 6;
        while (path[k] >= '0' && path[k] <= '9')
            ++k;
        if (path[k] == '\0' || path[k] == '/')
        {
            root_len = k;
            anchored = 1;
        }
    }
    else if (path[0] == '/')
    {
        root_len = 1;
        anchored = 1;
    }

    const char* seg_ptr[64];
    int seg_len[64];
    int seg_count = 0;
    int i = root_len;
    while (path[i] != '\0')
    {
        while (path[i] == '/')
            ++i;
        if (path[i] == '\0')
            break;
        int start = i;
        while (path[i] != '\0' && path[i] != '/')
            ++i;
        int len = i - start;
        if (len == 1 && path[start] == '.')
            continue;
        if (len == 2 && path[start] == '.' && path[start + 1] == '.')
        {
            if (seg_count > 0)
                --seg_count;
            continue;
        }
        if (seg_count >= 64)
        {
            int full = 0;
            while (path[full] != '\0')
                ++full;
            return full;
        }
        seg_ptr[seg_count] = path + start;
        seg_len[seg_count] = len;
        ++seg_count;
    }

    int out = root_len;
    for (int s = 0; s < seg_count; ++s)
    {
        if (out > 0 && path[out - 1] != '/')
            path[out++] = '/';
        const char* src = seg_ptr[s];
        const int slen = seg_len[s];
        for (int k = 0; k < slen; ++k)
            path[out++] = src[k];
    }
    if (out == 0 && !anchored)
    {
        path[0] = '.';
        out = 1;
    }
    path[out] = '\0';
    return out;
}

int kernel32_make_disk0_fallback(const char* path, int path_len, char* out, int out_cap)
{
    static const char kPrefix[] = "/disk/0/";
    if (path == (const char*)0 || out == (char*)0 || path_len <= 0 || path[0] == '/' || path[0] == '\\')
        return 0;
    if (kernel32_path_has_dotdot(path))
        return 0;
    if (8 + path_len + 1 > out_cap)
        return 0;
    int k = 0;
    for (int i = 0; i < 8; ++i)
        out[k++] = kPrefix[i];
    for (int i = 0; i < path_len && path[i] != '\0'; ++i)
        out[k++] = (path[i] == '\\') ? '/' : path[i];
    out[k] = '\0';
    return k;
}

/* Normalise `in` into forward-slash DuetOS `out`:
 *   "X:\foo\bar\*" -> out="/disk/0/foo/bar", pattern_out="*"
 *   "*.txt"        -> out="/disk/0",         pattern_out="*.txt"
 * `pattern_out` may be NULL — caller doesn't care about the
 * pattern (no glob filtering). Cap at 63 bytes so the kernel's
 * path-copy buffer doesn't truncate the leaf. */
static int NormalizePathA(const char* in, char* out, unsigned long out_cap, char* pattern_out, unsigned long pat_cap)
{
    if (out_cap == 0)
        return 0;

    unsigned long prefix_len = 0;
    unsigned long consumed = Win32PathPrefixA(in, out, out_cap, &prefix_len);
    in += consumed;

    unsigned long ci = prefix_len;
    unsigned long last_sep = ci;
    int has_sep = (prefix_len > 0); /* "/disk/N" is itself a separator-bearing prefix. */
    if (prefix_len > 0 && in[0] != '\0' && in[0] != '\\' && in[0] != '/' && ci + 1 < out_cap)
    {
        out[ci++] = '/';
        last_sep = ci - 1;
    }
    while (in[0] != '\0' && ci + 1 < out_cap)
    {
        char c = (in[0] == '\\') ? '/' : in[0];
        out[ci] = c;
        if (c == '/')
        {
            last_sep = ci;
            has_sep = 1;
        }
        ++ci;
        ++in;
    }
    const int complete = (in[0] == '\0');
    out[ci] = '\0';
    if (pattern_out && pat_cap > 0)
        pattern_out[0] = '\0';
    if (has_sep)
    {
        const char* tail = out + last_sep + 1;
        if (tail[0] == '\0' && last_sep > 0)
        {
            out[last_sep] = '\0';
        }
        else if (LeafIsGlob(tail))
        {
            if (pattern_out && pat_cap > 0)
            {
                unsigned long pi = 0;
                for (; tail[pi] != '\0' && pi + 1 < pat_cap; ++pi)
                    pattern_out[pi] = tail[pi];
                pattern_out[pi] = '\0';
            }
            out[last_sep] = '\0';
        }
        const int was_dot_slash = (out[0] == '.' && out[1] == '/');
        (void)kernel32_collapse_dot_segments(out);
        /* Relative current-dir forms (e.g. dot-backslash-star or dot-slash-sub)
         * collapse to "." or "sub"; map them to DuetOS's active FAT32 root
         * "/disk/0" so tools like Ninja can enumerate the working directory. */
        if (out[0] == '.' && out[1] == '\0' && out_cap >= 8)
        {
            static const char kDiskRoot[] = "/disk/0";
            for (unsigned long k = 0; k < 8; ++k)
                out[k] = kDiskRoot[k];
        }
        else if (was_dot_slash && out[0] != '/' && !kernel32_path_has_dotdot(out))
        {
            char tmp_rel[64];
            int rel_len = 0;
            while (out[rel_len] != '\0' && rel_len < 54)
            {
                tmp_rel[rel_len] = out[rel_len];
                ++rel_len;
            }
            tmp_rel[rel_len] = '\0';
            if (rel_len > 0 && (unsigned long)(8 + rel_len + 1) <= out_cap)
            {
                char joined[64];
                int jlen = kernel32_make_disk0_fallback(tmp_rel, rel_len, joined, (int)sizeof(joined));
                if (jlen > 0 && (unsigned long)(jlen + 1) <= out_cap)
                {
                    for (int k = 0; k <= jlen; ++k)
                        out[k] = joined[k];
                }
            }
        }
    }
    else if (out[0] != '\0' && pattern_out && pat_cap > 0 && out_cap >= 8 && !kernel32_path_has_dotdot(out))
    {
        static const char kDiskRoot[] = "/disk/0";
        if (!(out[0] == '.' && out[1] == '\0'))
        {
            unsigned long pi = 0;
            for (; out[pi] != '\0' && pi + 1 < pat_cap; ++pi)
                pattern_out[pi] = out[pi];
            pattern_out[pi] = '\0';
        }
        for (unsigned long k = 0; k < 8; ++k)
            out[k] = kDiskRoot[k];
    }
    return complete;
}

static int NormalizePathW(const wchar_t16* in, char* out, unsigned long out_cap, char* pattern_out,
                          unsigned long pat_cap)
{
    if (out_cap == 0 || in == (const wchar_t16*)0)
        return 0;
    char raw[256];
    const int n = Win32WidePathToNarrow(in, raw, (int)sizeof(raw));
    if (n < 0)
    {
        SetLastError(n == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */
                                               : 123u /* ERROR_INVALID_NAME */);
        out[0] = '\0';
        return 0;
    }
    if (!NormalizePathA(raw, out, out_cap, pattern_out, pat_cap))
    {
        SetLastError(206u /* ERROR_FILENAME_EXCED_RANGE */);
        out[0] = '\0';
        return 0;
    }
    return 1;
}

static int FindGlobMatch(const char* pattern, const char* name)
{
    return duet_win32_dos_glob_match(pattern, name);
}

/* Per-handle pattern table — FindFirstFile installs a slot,
 * FindNextFile looks it up, FindClose retires it. 16 slots cover
 * nested Win32 directory enumerations cleanly. */
struct FindHandleSlot
{
    long long handle;
    int in_use;
    char pattern[64];
};
static struct FindHandleSlot g_find_slots[16];

static void FindSlotInstall(long long h, const char* pattern)
{
    /* Reuse-or-allocate. A previous handle with the same number
     * (impossible in practice — kernel issues fresh handles) is
     * overwritten cleanly. */
    int free_idx = -1;
    for (int i = 0; i < (int)(sizeof(g_find_slots) / sizeof(g_find_slots[0])); ++i)
    {
        if (g_find_slots[i].in_use && g_find_slots[i].handle == h)
        {
            free_idx = i;
            break;
        }
        if (!g_find_slots[i].in_use && free_idx < 0)
            free_idx = i;
    }
    if (free_idx < 0)
        return; /* table full — fallback to no-filter */
    g_find_slots[free_idx].handle = h;
    g_find_slots[free_idx].in_use = 1;
    unsigned long pi = 0;
    if (pattern)
    {
        for (; pattern[pi] != '\0' && pi + 1 < sizeof(g_find_slots[free_idx].pattern); ++pi)
            g_find_slots[free_idx].pattern[pi] = pattern[pi];
    }
    g_find_slots[free_idx].pattern[pi] = '\0';
}

static const char* FindSlotPattern(long long h)
{
    for (int i = 0; i < (int)(sizeof(g_find_slots) / sizeof(g_find_slots[0])); ++i)
    {
        if (g_find_slots[i].in_use && g_find_slots[i].handle == h)
            return g_find_slots[i].pattern;
    }
    return ""; /* no slot = no filter */
}

static void FindSlotRelease(long long h)
{
    for (int i = 0; i < (int)(sizeof(g_find_slots) / sizeof(g_find_slots[0])); ++i)
    {
        if (g_find_slots[i].in_use && g_find_slots[i].handle == h)
        {
            g_find_slots[i].in_use = 0;
            g_find_slots[i].handle = 0;
            g_find_slots[i].pattern[0] = '\0';
            return;
        }
    }
}

static void DefaultFileTime(struct Win32FileTime_t* ft)
{
    /* 2026-01-01T00:00:00Z FILETIME (0x01DC7AD0A8000000ULL) so build tools
     * such as Ninja see a valid positive mtime instead of "missing" (0). */
    ft->dwLowDateTime = 0xA8000000u;
    ft->dwHighDateTime = 0x01DC7AD0u;
}

static void FillFindDataA(const struct Win32DirEntryReport_t* r, struct Win32FindDataA_t* fd)
{
    fd->dwFileAttributes = r->attributes;
    DefaultFileTime(&fd->ftCreationTime);
    DefaultFileTime(&fd->ftLastAccessTime);
    DefaultFileTime(&fd->ftLastWriteTime);
    fd->nFileSizeLow = (DWORD)(r->size_bytes & 0xFFFFFFFFULL);
    fd->nFileSizeHigh = (DWORD)((r->size_bytes >> 32) & 0xFFFFFFFFULL);
    fd->dwReserved0 = 0;
    fd->dwReserved1 = 0;
    for (unsigned long i = 0; i < 260; ++i)
        fd->cFileName[i] = (i < 64) ? r->name[i] : 0;
    for (unsigned long i = 0; i < 14; ++i)
        fd->cAlternateFileName[i] = 0;
}

static void FillFindDataW(const struct Win32DirEntryReport_t* r, struct Win32FindDataW_t* fd)
{
    fd->dwFileAttributes = r->attributes;
    DefaultFileTime(&fd->ftCreationTime);
    DefaultFileTime(&fd->ftLastAccessTime);
    DefaultFileTime(&fd->ftLastWriteTime);
    fd->nFileSizeLow = (DWORD)(r->size_bytes & 0xFFFFFFFFULL);
    fd->nFileSizeHigh = (DWORD)((r->size_bytes >> 32) & 0xFFFFFFFFULL);
    fd->dwReserved0 = 0;
    fd->dwReserved1 = 0;
    for (unsigned long i = 0; i < 260; ++i)
        fd->cFileName[i] = (i < 64) ? (wchar_t16)(unsigned char)r->name[i] : 0;
    for (unsigned long i = 0; i < 14; ++i)
        fd->cAlternateFileName[i] = 0;
}

/* Walk past kernel-returned entries until one matches `pattern` or
 * the iteration ends. Empty pattern means "no filter". Returns the
 * raw DirNextSyscall return code (1=hit, 0=end, <0=error) for the
 * first matching entry. */
static long long FindWalkUntilMatch(long long h, const char* pattern, struct Win32DirEntryReport_t* r)
{
    for (;;)
    {
        long long rc = DirNextSyscall(h, r);
        if (rc != 1)
            return rc;
        if (FindGlobMatch(pattern, r->name))
            return 1;
    }
}

static int FindPathIsRoot(const char* p)
{
    if (p == (const char*)0 || p[0] != '/')
        return 0;
    if (p[1] == '\0')
        return 1;
    if (p[1] == 'd' && p[2] == 'i' && p[3] == 's' && p[4] == 'k' && p[5] == '/' && p[6] >= '0' && p[6] <= '9')
    {
        int i = 6;
        while (p[i] >= '0' && p[i] <= '9')
            ++i;
        if (p[i] == '\0')
            return 1;
    }
    return 0;
}

static long long FindOpenFirstMatch(char* kpath, unsigned long kpath_cap, char* pattern, unsigned long pat_cap,
                                    struct Win32DirEntryReport_t* out_entry)
{
    /* Win32 FindFirstFile without a wildcard (e.g. "X:\\Lib\\encodings")
     * queries the entry itself inside its parent directory, NOT the
     * children inside that directory. Calling DirOpenSyscall on a target
     * directory directly would return its first child (e.g. __init__.py
     * with FILE_ATTRIBUTE_ARCHIVE), breaking CPython os.stat / _path_isdir. */
    if (pattern[0] == '\0' && !kernel32_path_has_dotdot(kpath))
    {
        if (FindPathIsRoot(kpath))
            return -1;
        int last_sep = -1;
        for (int i = 0; kpath[i] != '\0'; ++i)
        {
            if (kpath[i] == '/')
                last_sep = i;
        }
        if (last_sep >= 0 && kpath[last_sep + 1] != '\0')
        {
            unsigned long pi = 0;
            const char* tail = kpath + last_sep + 1;
            for (; tail[pi] != '\0' && pi + 1 < pat_cap; ++pi)
                pattern[pi] = tail[pi];
            pattern[pi] = '\0';
            kpath[last_sep == 0 ? 1 : last_sep] = '\0';
        }
    }

    long long h = DirOpenSyscall(kpath);
    if (h < 0 && kpath[0] != '/' && !kernel32_path_has_dotdot(kpath))
    {
        int len = 0;
        while (kpath[len] != '\0')
            ++len;
        char disk0_buf[256];
        int dlen = kernel32_make_disk0_fallback(kpath, len, disk0_buf, (int)sizeof(disk0_buf));
        if (dlen > 0 && (unsigned long)(dlen + 1) <= kpath_cap)
        {
            h = DirOpenSyscall(disk0_buf);
            if (h >= 0)
            {
                for (int i = 0; i <= dlen; ++i)
                    kpath[i] = disk0_buf[i];
            }
        }
    }
    if (h < 0)
        return -1;
    long long rc = FindWalkUntilMatch(h, pattern, out_entry);
    if (rc != 1)
    {
        FindClose((HANDLE)h);
        return -1;
    }
    return h;
}

__declspec(dllexport) HANDLE FindFirstFileA(const char* path, void* find_data)
{
    if (path == (const char*)0 || find_data == (void*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)(long long)-1;
    }
    char kpath[256];
    char pattern[64];
    for (unsigned long i = 0; i < sizeof(kpath); ++i)
        kpath[i] = 0;
    if (!NormalizePathA(path, kpath, sizeof(kpath), pattern, sizeof(pattern)))
    {
        SetLastError(206u /* ERROR_FILENAME_EXCED_RANGE */);
        return (HANDLE)(long long)-1;
    }
    struct Win32DirEntryReport_t r;
    long long h = FindOpenFirstMatch(kpath, sizeof(kpath), pattern, sizeof(pattern), &r);
    if (h < 0)
    {
        SetLastError(2u /* ERROR_FILE_NOT_FOUND */);
        return (HANDLE)(long long)-1;
    }
    FillFindDataA(&r, (struct Win32FindDataA_t*)find_data);
    FindSlotInstall(h, pattern);
    return (HANDLE)h;
}

__declspec(dllexport) HANDLE FindFirstFileW(const wchar_t16* path, void* find_data)
{
    if (path == (const WCHAR_t*)0 || find_data == (void*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)(long long)-1;
    }
    char kpath[256];
    char pattern[64];
    for (unsigned long i = 0; i < sizeof(kpath); ++i)
        kpath[i] = 0;
    if (!NormalizePathW(path, kpath, sizeof(kpath), pattern, sizeof(pattern)))
        return (HANDLE)(long long)-1;
    struct Win32DirEntryReport_t r;
    long long h = FindOpenFirstMatch(kpath, sizeof(kpath), pattern, sizeof(pattern), &r);
    if (h < 0)
    {
        SetLastError(2u /* ERROR_FILE_NOT_FOUND */);
        return (HANDLE)(long long)-1;
    }
    FillFindDataW(&r, (struct Win32FindDataW_t*)find_data);
    FindSlotInstall(h, pattern);
    return (HANDLE)h;
}

__declspec(dllexport) HANDLE FindFirstFileExA(const char* lpFileName, int fInfoLevelId, void* lpFindFileData,
                                              int fSearchOp, void* lpSearchFilter, DWORD dwAdditionalFlags)
{
    (void)fInfoLevelId;
    (void)fSearchOp;
    (void)lpSearchFilter;
    (void)dwAdditionalFlags;
    return FindFirstFileA(lpFileName, lpFindFileData);
}

__declspec(dllexport) HANDLE FindFirstFileExW(const wchar_t16* lpFileName, int fInfoLevelId, void* lpFindFileData,
                                              int fSearchOp, void* lpSearchFilter, DWORD dwAdditionalFlags)
{
    (void)fInfoLevelId;
    (void)fSearchOp;
    (void)lpSearchFilter;
    (void)dwAdditionalFlags;
    return FindFirstFileW(lpFileName, lpFindFileData);
}

__declspec(dllexport) BOOL FindNextFileA(HANDLE h, void* find_data)
{
    if (find_data == (void*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    struct Win32DirEntryReport_t r;
    long long rc = FindWalkUntilMatch((long long)h, FindSlotPattern((long long)h), &r);
    if (rc != 1)
    {
        SetLastError(18u /* ERROR_NO_MORE_FILES */);
        return 0;
    }
    FillFindDataA(&r, (struct Win32FindDataA_t*)find_data);
    return 1;
}

__declspec(dllexport) BOOL FindNextFileW(HANDLE h, void* find_data)
{
    if (find_data == (void*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    struct Win32DirEntryReport_t r;
    long long rc = FindWalkUntilMatch((long long)h, FindSlotPattern((long long)h), &r);
    if (rc != 1)
    {
        SetLastError(18u /* ERROR_NO_MORE_FILES */);
        return 0;
    }
    FillFindDataW(&r, (struct Win32FindDataW_t*)find_data);
    return 1;
}

/* FindClose — calls SYS_FILE_CLOSE (= 22), which already routes the
 * kWin32DirBase range to the directory snapshot teardown. Releases
 * the per-handle pattern slot regardless of the kernel return.
 *
 * This issued syscall 9 (SYS_GETLASTERROR) under a comment claiming it
 * was SYS_FILE_CLOSE, so the directory snapshot was NEVER torn down and
 * the kernel handle slot leaked until process exit. Reading last-error
 * with the handle in rdi is harmless, which is exactly why it went
 * unnoticed: FindClose returned 1 and nothing complained. */
__declspec(dllexport) BOOL FindClose(HANDLE h)
{
    k32_fs_sys_close((long long)h);
    FindSlotRelease((long long)h);
    return 1;
}

/* CreateProcessA / CreateProcessW — subprocess spawn via the new
 * SYS_PROCESS_SPAWN (= 158). v0 ignores most CreateProcess
 * parameters; only the application path is honoured (via
 * lpApplicationName, or extracted from the first token of
 * lpCommandLine if lpApplicationName is NULL).
 *
 * The selected executable is normalized through the shared Win32 path
 * translator, so drive prefixes and backslashes reach the kernel as
 * "/disk/<idx>/<rest>". The current spawn ABI still carries no arguments,
 * environment block, current directory, or creation flags; only launch-path
 * correctness is claimed here.
 *
 * On success, fills lpProcessInformation->hProcess /
 * dwProcessId / hThread / dwThreadId. hThread is collapsed to 0
 * (no separate Win32 thread handle for the new process's primary
 * thread; callers that need it can NtOpenThread the tid).
 */
struct ProcessInformation_t
{
    HANDLE hProcess;
    HANDLE hThread;
    DWORD dwProcessId;
    DWORD dwThreadId;
};

/* STARTUPINFO layout: Win32's STARTUPINFOA/W is 104 bytes on x64.
 * Field order is shared between A and W (only lpDesktop / lpTitle
 * point at different string types). We decode dwFlags + the three
 * std handles to drive STARTF_USESTDHANDLES inheritance.
 *
 * Offsets (from the SDK):
 *   +0   DWORD cb              ; sizeof(STARTUPINFO)
 *   +8   LPSTR lpReserved      ; (8 bytes)
 *   +16  LPSTR lpDesktop       ; (8 bytes)
 *   +24  LPSTR lpTitle         ; (8 bytes)
 *   +32  DWORD dwX
 *   +36  DWORD dwY
 *   +40  DWORD dwXSize
 *   +44  DWORD dwYSize
 *   +48  DWORD dwXCountChars
 *   +52  DWORD dwYCountChars
 *   +56  DWORD dwFillAttribute
 *   +60  DWORD dwFlags
 *   +64  WORD  wShowWindow
 *   +66  WORD  cbReserved2
 *   +72  LPBYTE lpReserved2
 *   +80  HANDLE hStdInput
 *   +88  HANDLE hStdOutput
 *   +96  HANDLE hStdError
 */
#define STARTF_USESTDHANDLES 0x00000100
#define STARTUPINFO_FLAGS_OFFSET 60
#define STARTUPINFO_STDIN_OFFSET 80
#define STARTUPINFO_STDOUT_OFFSET 88
#define STARTUPINFO_STDERR_OFFSET 96
#define STARTUPINFO_SIZE 104

/* GetStartupInfoW / GetStartupInfoA — fill the caller's STARTUPINFO.
 *
 * Load-bearing for wWinMain PEs: the MSVC CRT startup reads
 * cbReserved2 (+66) / lpReserved2 (+72) to rebuild inherited file
 * handles, walking lpReserved2 as a packed handle array of length
 * cbReserved2. If this were a NO-OP the struct is uninitialised
 * stack garbage, so the CRT iterates a garbage-length loop over a
 * garbage pointer — corrupting state into an intermittent, ASLR-
 * dependent crash at varying RIPs (observed: charmap.exe writing to
 * NULL at a function prologue, ~1 boot in 6). Zero-filling forces
 * cbReserved2 = 0 (CRT skips the inherited-handle walk — the correct
 * "launched normally" state) and dwFlags = 0 (no STARTF_USESTDHANDLES,
 * so the CRT uses default std handles). cb is set to the struct size.
 * A and W share the binary layout (only lpDesktop/lpTitle point at
 * different string types, left NULL here), so A defers to W.
 */
__declspec(dllexport) void GetStartupInfoW(void* lpStartupInfo)
{
    if (lpStartupInfo == (void*)0)
        return;
    unsigned char* p = (unsigned char*)lpStartupInfo;
    for (int i = 0; i < STARTUPINFO_SIZE; ++i)
        p[i] = 0;
    *(unsigned int*)p = (unsigned int)STARTUPINFO_SIZE; /* cb */
}

__declspec(dllexport) void GetStartupInfoA(void* lpStartupInfo)
{
    GetStartupInfoW(lpStartupInfo);
}

struct ProcessSpawnStdio_t
{
    unsigned long long stdin_handle;
    unsigned long long stdout_handle;
    unsigned long long stderr_handle;
};

/* SYS_PROCESS_SPAWN_EX out layout with OutThread | OutProcess. */
struct ProcessSpawnThreadOut_t
{
    unsigned long long thread_handle;
    unsigned long long thread_id;
    unsigned long long process_handle;
};

static char g_win32_cwd[260];
static int g_win32_cwd_init = 0;

static void win32_cwd_ensure_init(void)
{
    if (g_win32_cwd_init)
        return;
    g_win32_cwd_init = 1;
#ifndef DUETOS_K32_FS_HOST_TEST
    const char* env_cwd = (const char*)(unsigned long long)(0x65000000ULL + 0x580ULL);
    if (env_cwd[0] != '\0')
    {
        int i = 0;
        for (; i < 127 && env_cwd[i] != '\0'; ++i)
            g_win32_cwd[i] = env_cwd[i];
        g_win32_cwd[i] = '\0';
        return;
    }
#endif
    g_win32_cwd[0] = 'X';
    g_win32_cwd[1] = ':';
    g_win32_cwd[2] = '\\';
    g_win32_cwd[3] = '\0';
}

static void win32_extract_stdio_bundle(const void* lpStartupInfo, BOOL bInheritHandles, struct ProcessSpawnStdio_t* out,
                                       int* have_bundle)
{
    *have_bundle = 0;
    out->stdin_handle = 0;
    out->stdout_handle = 0;
    out->stderr_handle = 0;
    if (lpStartupInfo == (const void*)0)
        return;
    if (!bInheritHandles)
        return;
    const unsigned char* base = (const unsigned char*)lpStartupInfo;
    DWORD flags;
    __builtin_memcpy(&flags, base + STARTUPINFO_FLAGS_OFFSET, sizeof(flags));
    if ((flags & STARTF_USESTDHANDLES) == 0)
        return;
    HANDLE h_in, h_out, h_err;
    __builtin_memcpy(&h_in, base + STARTUPINFO_STDIN_OFFSET, sizeof(h_in));
    __builtin_memcpy(&h_out, base + STARTUPINFO_STDOUT_OFFSET, sizeof(h_out));
    __builtin_memcpy(&h_err, base + STARTUPINFO_STDERR_OFFSET, sizeof(h_err));
    out->stdin_handle = (unsigned long long)(UINT_PTR)h_in;
    out->stdout_handle = (unsigned long long)(UINT_PTR)h_out;
    out->stderr_handle = (unsigned long long)(UINT_PTR)h_err;
    *have_bundle = 1;
}

__declspec(dllexport) BOOL CreateProcessA(const char* lpApplicationName, char* lpCommandLine, void* lpProcessAttributes,
                                          void* lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags,
                                          void* lpEnvironment, const char* lpCurrentDirectory, void* lpStartupInfo,
                                          void* lpProcessInformation)
{
    (void)lpProcessAttributes;
    (void)lpThreadAttributes;
    (void)lpEnvironment;
    char executable[256];
    if (!Win32ExtractCreateProcessExecutableA(lpApplicationName, lpCommandLine, executable, sizeof(executable)))
        return 0;
    char path[256];
    if (!NormalizePathA(executable, path, sizeof(path), (char*)0, 0) || path[0] == '\0')
        return 0;

    struct ProcessSpawnStdio_t bundle;
    int have_bundle = 0;
    win32_extract_stdio_bundle(lpStartupInfo, bInheritHandles, &bundle, &have_bundle);

    win32_cwd_ensure_init();
    const char* cwd_ptr =
        (lpCurrentDirectory != (const char*)0 && lpCurrentDirectory[0] != '\0') ? lpCurrentDirectory : g_win32_cwd;

    long long has_cmdline = (lpCommandLine != (char*)0 && lpCommandLine[0] != '\0') ? 1LL : 0LL;
    long long cmdline_arg = has_cmdline ? (long long)lpCommandLine : 0LL;
    long long create_suspended = (dwCreationFlags & 0x00000004u) ? 2LL : 0LL;
    long long has_cwd = (cwd_ptr != (const char*)0 && cwd_ptr[0] != '\0') ? 4LL : 0LL;
    /* OutThread | OutProcess: PROCESS_INFORMATION carries two real handles. */
    long long want_thread = (lpProcessInformation != (void*)0) ? (8LL | 16LL) : 0LL;
    long long spawn_flags = has_cmdline | create_suspended | has_cwd | want_thread;

    struct ProcessSpawnThreadOut_t thread_out;
    thread_out.thread_handle = 0;
    thread_out.thread_id = 0;
    thread_out.process_handle = 0;

    long long pid;
#ifdef DUETOS_K32_FS_HOST_TEST
    const int use_ex = (have_bundle || create_suspended || has_cwd || want_thread) ? 1 : 0;
    pid = k32_fs_sys_spawn(path, spawn_flags, have_bundle, &bundle, has_cmdline, cmdline_arg, use_ex, has_cwd, cwd_ptr,
                           want_thread, &thread_out);
#else
    if (have_bundle || create_suspended || has_cwd || want_thread)
    {
        register long long r10_reg __asm__("r10") = cmdline_arg;
        register long long r8_reg __asm__("r8") = has_cwd ? (long long)cwd_ptr : 0LL;
        register long long r9_reg __asm__("r9") = want_thread ? (long long)&thread_out : 0LL;
        __asm__ volatile("int $0x80"
                         : "=a"(pid)
                         : "a"((long long)190), /* SYS_PROCESS_SPAWN_EX */
                           "D"((long long)path), "S"(spawn_flags), "d"(have_bundle ? (long long)&bundle : 0LL),
                           "r"(r10_reg), "r"(r8_reg), "r"(r9_reg)
                         : "memory");
    }
    else
    {
        __asm__ volatile("int $0x80"
                         : "=a"(pid)
                         : "a"((long long)158), /* SYS_PROCESS_SPAWN */
                           "D"((long long)path), "S"(has_cmdline), "d"(cmdline_arg)
                         : "memory");
    }
#endif /* DUETOS_K32_FS_HOST_TEST */
    if (pid < 0)
        return 0;
    if (lpProcessInformation != (void*)0)
    {
        struct ProcessInformation_t* pi = (struct ProcessInformation_t*)lpProcessInformation;
        pi->hProcess = (HANDLE)(unsigned long long)thread_out.process_handle;
        pi->hThread = (HANDLE)(unsigned long long)thread_out.thread_handle;
        pi->dwProcessId = (DWORD)pid;
        pi->dwThreadId = (DWORD)(thread_out.thread_id != 0 ? thread_out.thread_id : (unsigned long long)pid);
    }
    return 1;
}

__declspec(dllexport) BOOL CreateProcessW(const wchar_t16* lpApplicationName, wchar_t16* lpCommandLine,
                                          void* lpProcessAttributes, void* lpThreadAttributes, BOOL bInheritHandles,
                                          DWORD dwCreationFlags, void* lpEnvironment,
                                          const wchar_t16* lpCurrentDirectory, void* lpStartupInfo,
                                          void* lpProcessInformation)
{
    char path[256];
    if (!Win32ExtractCreateProcessExecutableW((const unsigned short*)lpApplicationName,
                                              (const unsigned short*)lpCommandLine, path, sizeof(path)))
        return 0;
    char cmdline[384];
    cmdline[0] = '\0';
    if (lpCommandLine != (wchar_t16*)0)
    {
        const int nc = Win32WidePathToNarrow((const unsigned short*)lpCommandLine, cmdline, (int)sizeof(cmdline));
        if (nc < 0)
        {
            SetLastError(nc == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */
                                                    : 123u /* ERROR_INVALID_NAME */);
            return 0;
        }
    }
    char cwd[128];
    cwd[0] = '\0';
    if (lpCurrentDirectory != (const wchar_t16*)0)
    {
        const int nd = Win32WidePathToNarrow((const unsigned short*)lpCurrentDirectory, cwd, (int)sizeof(cwd));
        if (nd < 0)
        {
            SetLastError(nd == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */
                                                    : 123u /* ERROR_INVALID_NAME */);
            return 0;
        }
    }
    return CreateProcessA(path, cmdline[0] != '\0' ? cmdline : (char*)0, lpProcessAttributes, lpThreadAttributes,
                          bInheritHandles, dwCreationFlags, lpEnvironment, cwd[0] != '\0' ? cwd : (const char*)0,
                          lpStartupInfo, lpProcessInformation);
}

__declspec(dllexport) BOOL CopyFileA(const char* src, const char* dst, BOOL fail_if_exists)
{
    (void)src;
    (void)dst;
    (void)fail_if_exists;
    return 0;
}

__declspec(dllexport) BOOL CopyFileW(const wchar_t16* src, const wchar_t16* dst, BOOL fail_if_exists)
{
    (void)src;
    (void)dst;
    (void)fail_if_exists;
    return 0;
}

__declspec(dllexport) BOOL CopyFileExW(const wchar_t16* src, const wchar_t16* dst, void* progress_routine, void* data,
                                       BOOL* cancel, DWORD flags)
{
    (void)progress_routine;
    (void)data;
    (void)cancel;
    return CopyFileW(src, dst, (flags & 0x1u) ? 1 : 0);
}

__declspec(dllexport) BOOL ReplaceFileW(const wchar_t16* replaced, const wchar_t16* replacement,
                                        const wchar_t16* backup, DWORD flags, void* exclude, void* reserved)
{
    (void)replaced;
    (void)replacement;
    (void)backup;
    (void)flags;
    (void)exclude;
    (void)reserved;
    SetLastError(2);
    return 0;
}

__declspec(dllexport) BOOL DeleteFileA(const char* path)
{
    if (path == (const char*)0)
        return 0;
    /* Run through the same Win32 path translator the Find* /
     * CreateProcess paths use so a "C:\\..." path resolves
     * through the kernel's "/disk/N" routing. NormalizePathA
     * with no glob-pattern out parameter is a pure translator. */
    char kpath[256];
    for (unsigned long i = 0; i < sizeof(kpath); ++i)
        kpath[i] = 0;
    if (!NormalizePathA(path, kpath, sizeof(kpath), (char*)0, 0))
    {
        SetLastError(206u /* ERROR_FILENAME_EXCED_RANGE */);
        return 0;
    }
    int len = 0;
    while (kpath[len] != '\0' && len < 255)
        ++len;
    long long status = k32_fs_sys_unlink(kpath, len);
    if (status == 0)
        return 1;
    /* NTSTATUS -> Win32: sharing violation (a handle lacks FILE_SHARE_DELETE),
     * access denied, otherwise the file was not found. */
    if ((unsigned long long)status == 0xC0000043ULL)
        SetLastError(32u /* ERROR_SHARING_VIOLATION */);
    else if ((unsigned long long)status == 0xC0000022ULL)
        SetLastError(5u /* ERROR_ACCESS_DENIED */);
    else
        SetLastError(2u /* ERROR_FILE_NOT_FOUND */);
    return 0;
}

#include "kernel32_wpath.h"

__declspec(dllexport) BOOL DeleteFileW(const wchar_t16* path)
{
    if (path == (const WCHAR_t*)0)
        return 0;
    char ascii[256];
    /* A code unit above 0xFF (or an over-long path) must fail, not be masked
     * into a different path. */
    const int n = Win32WidePathToNarrow(path, ascii, (int)sizeof(ascii));
    if (n < 0)
    {
        SetLastError(n == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */ : 123u /* ERROR_INVALID_NAME */);
        return 0;
    }
    return DeleteFileA(ascii);
}

__declspec(dllexport) BOOL MoveFileA(const char* src, const char* dst)
{
    if (src == (const char*)0 || dst == (const char*)0)
        return 0;
    char ksrc[256];
    char kdst[256];
    for (unsigned long i = 0; i < sizeof(ksrc); ++i)
        ksrc[i] = 0;
    for (unsigned long i = 0; i < sizeof(kdst); ++i)
        kdst[i] = 0;
    if (!NormalizePathA(src, ksrc, sizeof(ksrc), (char*)0, 0) || !NormalizePathA(dst, kdst, sizeof(kdst), (char*)0, 0))
    {
        SetLastError(206u /* ERROR_FILENAME_EXCED_RANGE */);
        return 0;
    }
    int slen = 0;
    while (ksrc[slen] != '\0' && slen < 255)
        ++slen;
    int dlen = 0;
    while (kdst[dlen] != '\0' && dlen < 255)
        ++dlen;
    long long status = k32_fs_sys_rename(ksrc, slen, kdst, dlen);
    if (status == 0)
        return 1;
    /* NTSTATUS -> Win32: sharing violation (the source or a replaced
     * destination is held without FILE_SHARE_DELETE), access denied,
     * otherwise the kernel's undifferentiated collision / missing source. */
    if ((unsigned long long)status == 0xC0000043ULL)
        SetLastError(32u /* ERROR_SHARING_VIOLATION */);
    else if ((unsigned long long)status == 0xC0000022ULL)
        SetLastError(5u /* ERROR_ACCESS_DENIED */);
    else
        SetLastError(183u /* ERROR_ALREADY_EXISTS */);
    return 0;
}

__declspec(dllexport) BOOL MoveFileW(const wchar_t16* src, const wchar_t16* dst)
{
    if (src == (const WCHAR_t*)0 || dst == (const WCHAR_t*)0)
        return 0;
    char ascii_src[256];
    char ascii_dst[256];
    const int ns = Win32WidePathToNarrow(src, ascii_src, (int)sizeof(ascii_src));
    const int nd = ns < 0 ? 0 : Win32WidePathToNarrow(dst, ascii_dst, (int)sizeof(ascii_dst));
    if (ns < 0 || nd < 0)
    {
        const int bad = ns < 0 ? ns : nd;
        SetLastError(bad == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */
                                                 : 123u /* ERROR_INVALID_NAME */);
        return 0;
    }
    return MoveFileA(ascii_src, ascii_dst);
}

struct Win32FileAttributeData_t
{
    DWORD dwFileAttributes;
    struct Win32FileTime_t ftCreationTime;
    struct Win32FileTime_t ftLastAccessTime;
    struct Win32FileTime_t ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
};
_Static_assert(sizeof(struct Win32FileAttributeData_t) == 36, "WIN32_FILE_ATTRIBUTE_DATA must be 36 bytes");

#ifndef DUETOS_K32_FS_HOST_TEST
static long long QueryAttrsSyscall(const char* kpath, int len, unsigned char* info56)
{
    long long status;
    register long long r10 __asm__("r10") = 56;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)151), /* SYS_FILE_QUERY_ATTRIBUTES */
                       "D"((long long)kpath), "S"((long long)len), "d"((long long)info56), "r"(r10)
                     : "memory");
    return status;
}
#endif

static int Win32IsPrimaryRootKpath(const char* kpath)
{
    if (kpath == (const char*)0)
        return 0;
    if (kpath[0] == '/' && kpath[1] == '\0')
        return 1;
    if (kpath[0] == '/' && kpath[1] == 'd' && kpath[2] == 'i' && kpath[3] == 's' && kpath[4] == 'k' &&
        kpath[5] == '/' && kpath[6] == '0' && kpath[7] == '\0')
        return 1;
    return 0;
}

static int Win32PathIsRelativeA(const char* p)
{
    if (p == (const char*)0 || p[0] == '\0')
        return 0;
    if (p[0] == '/' || p[0] == '\\')
        return 0;
    if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':')
        return 0;
    return 1;
}

/* Resolve a Win32 or POSIX path (stripping \\?\ prefixes and resolving relative
 * paths against g_win32_cwd) into a canonical Win32 path ("X:\\", "X:\\a\\b") or
 * canonical POSIX path ("/", "/etc"). */
static int Win32ResolveCanonicalPathA(const char* raw, char* out, int out_cap)
{
    if (raw == (const char*)0 || raw[0] == '\0' || out == (char*)0 || out_cap < 4)
        return 0;
    win32_cwd_ensure_init();

    const char* p = raw;
    int had_ext_prefix = 0;
    for (;;)
    {
        if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/') && p[2] == '?' &&
            (p[3] == '\\' || p[3] == '/'))
        {
            p += 4;
            had_ext_prefix = 1;
        }
        else
            break;
    }
    if (p[0] == '\0')
        return 0;

    char drive = '\0';
    int posix_root = 0;
    const char* seg_ptr[64];
    int seg_len[64];
    int seg_count = 0;

    if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':')
    {
        drive = (p[0] >= 'a' && p[0] <= 'z') ? (char)(p[0] - 'a' + 'A') : p[0];
        p += 2;
    }
    else if (p[0] == '/' && !had_ext_prefix)
    {
        posix_root = 1;
        ++p;
    }
    else if (p[0] == '\\')
    {
        drive = (g_win32_cwd[0] >= 'A' && g_win32_cwd[0] <= 'Z' && g_win32_cwd[1] == ':') ? g_win32_cwd[0] : 'X';
        ++p;
    }
    else
    {
        /* Relative path: seed from g_win32_cwd first. */
        const char* c = g_win32_cwd;
        if (((c[0] >= 'A' && c[0] <= 'Z') || (c[0] >= 'a' && c[0] <= 'z')) && c[1] == ':')
        {
            drive = (c[0] >= 'a' && c[0] <= 'z') ? (char)(c[0] - 'a' + 'A') : c[0];
            c += 2;
        }
        else
        {
            posix_root = 1;
        }
        while (*c != '\0')
        {
            while (*c == '\\' || *c == '/')
                ++c;
            if (*c == '\0')
                break;
            const char* st = c;
            while (*c != '\0' && *c != '\\' && *c != '/')
                ++c;
            int sl = (int)(c - st);
            if (sl == 1 && st[0] == '.')
                continue;
            if (sl == 2 && st[0] == '.' && st[1] == '.')
            {
                if (seg_count > 0)
                    --seg_count;
                continue;
            }
            if (seg_count < 64)
            {
                seg_ptr[seg_count] = st;
                seg_len[seg_count] = sl;
                ++seg_count;
            }
        }
    }

    while (*p != '\0')
    {
        while (*p == '\\' || *p == '/')
            ++p;
        if (*p == '\0')
            break;
        const char* st = p;
        while (*p != '\0' && *p != '\\' && *p != '/')
            ++p;
        int sl = (int)(p - st);
        if (sl == 1 && st[0] == '.')
            continue;
        if (sl == 2 && st[0] == '.' && st[1] == '.')
        {
            if (seg_count > 0)
                --seg_count;
            continue;
        }
        if (seg_count >= 64)
            return 0;
        seg_ptr[seg_count] = st;
        seg_len[seg_count] = sl;
        ++seg_count;
    }

    int o = 0;
    const char sep = posix_root ? '/' : '\\';
    if (!posix_root)
    {
        if (o + 3 >= out_cap)
            return 0;
        out[o++] = drive ? drive : 'X';
        out[o++] = ':';
        out[o++] = '\\';
    }
    else
    {
        out[o++] = '/';
    }

    for (int s = 0; s < seg_count; ++s)
    {
        if (s > 0)
        {
            if (o + 1 >= out_cap)
                return 0;
            out[o++] = sep;
        }
        for (int k = 0; k < seg_len[s]; ++k)
        {
            if (o + 1 >= out_cap)
                return 0;
            out[o++] = seg_ptr[s][k];
        }
    }
    out[o] = '\0';
    return o;
}

static void k32_copy_kpath(char* dst, int dst_cap, const char* src, int len)
{
    int i = 0;
    if (dst == (char*)0 || dst_cap <= 0)
        return;
    while (i < len && i < dst_cap - 1)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

/* Resolve `path` to the kernel path that exists and fill `info` from it.
 * `out_kpath` (optional, cap `out_cap`) receives the kernel path that the
 * successful SYS_FILE_QUERY_ATTRIBUTES used, so a mutating caller can target
 * the same object. */
static int QueryNetworkOpenInfoResolvedA(const char* path, unsigned char info[56], char* out_kpath, int out_cap)
{
    if (path == (const char*)0)
        return 0;
    char kpath[256];
    for (unsigned long i = 0; i < sizeof(kpath); ++i)
        kpath[i] = 0;
    if (!NormalizePathA(path, kpath, sizeof(kpath), (char*)0, 0))
        return 0;
    int len = 0;
    while (kpath[len] != '\0' && len < 255)
        ++len;
    if (len == 0)
        return 0;
    for (unsigned long i = 0; i < 56; ++i)
        info[i] = 0;
    if (QueryAttrsSyscall(kpath, len, info) == 0)
    {
        k32_copy_kpath(out_kpath, out_cap, kpath, len);
        return 1;
    }
    /* Drive roots ("/", "/disk/0" from "X:\\" / "C:\\") are always directories
     * even before/without a mounted FAT32 volume or trailing-slash root lookup. */
    if (Win32IsPrimaryRootKpath(kpath))
    {
        *(unsigned*)(info + 48) = 0x10u; /* FILE_ATTRIBUTE_DIRECTORY */
        k32_copy_kpath(out_kpath, out_cap, kpath, len);
        return 1;
    }
    /* Relative paths resolve against g_win32_cwd first when CWD is a subdir. */
    if (Win32PathIsRelativeA(path))
    {
        char abs_cwd[260];
        if (Win32ResolveCanonicalPathA(path, abs_cwd, (int)sizeof(abs_cwd)) > 0)
        {
            char cwd_kpath[256];
            for (unsigned long i = 0; i < sizeof(cwd_kpath); ++i)
                cwd_kpath[i] = 0;
            if (NormalizePathA(abs_cwd, cwd_kpath, sizeof(cwd_kpath), (char*)0, 0) > 0)
            {
                int clen = 0;
                while (cwd_kpath[clen] != '\0' && clen < 255)
                    ++clen;
                if (clen > 0)
                {
                    if (QueryAttrsSyscall(cwd_kpath, clen, info) == 0)
                    {
                        k32_copy_kpath(out_kpath, out_cap, cwd_kpath, clen);
                        return 1;
                    }
                    if (Win32IsPrimaryRootKpath(cwd_kpath))
                    {
                        *(unsigned*)(info + 48) = 0x10u;
                        k32_copy_kpath(out_kpath, out_cap, cwd_kpath, clen);
                        return 1;
                    }
                }
            }
        }
    }
    char disk_path[256];
    const int dlen = kernel32_make_disk0_fallback(kpath, len, disk_path, (int)sizeof(disk_path));
    if (dlen > 0 && QueryAttrsSyscall(disk_path, dlen, info) == 0)
    {
        k32_copy_kpath(out_kpath, out_cap, disk_path, dlen);
        return 1;
    }
    return 0;
}

static int QueryNetworkOpenInfoA(const char* path, unsigned char info[56])
{
    return QueryNetworkOpenInfoResolvedA(path, info, (char*)0, 0);
}

__declspec(dllexport) DWORD GetFileAttributesA(const char* path)
{
    unsigned char info[56];
    if (!QueryNetworkOpenInfoA(path, info))
    {
        SetLastError(2 /* ERROR_FILE_NOT_FOUND */);
        return 0xFFFFFFFFu; /* not found / no read permission */
    }
    return *(unsigned*)(info + 48);
}

__declspec(dllexport) BOOL GetFileAttributesExA(const char* lpFileName, int fInfoLevelId, void* lpFileInformation)
{
    if (lpFileName == (const char*)0 || lpFileInformation == (void*)0 || fInfoLevelId != 0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    unsigned char info[56];
    if (!QueryNetworkOpenInfoA(lpFileName, info))
    {
        SetLastError(2 /* ERROR_FILE_NOT_FOUND */);
        return 0;
    }
    struct Win32FileAttributeData_t* out = (struct Win32FileAttributeData_t*)lpFileInformation;
    out->dwFileAttributes = *(unsigned*)(info + 48);
    /* Ninja and similar build tools treat zero mtime as "missing"; synthesize
     * 2026-01-01T00:00:00Z when the filesystem provides no timestamps. */
    const unsigned long long wtime = *(unsigned long long*)(info + 16);
    const unsigned long long fallback_ft = 0x01DC7AD0A8000000ULL;
    const unsigned long long ctime = *(unsigned long long*)(info + 0);
    const unsigned long long atime = *(unsigned long long*)(info + 8);
    const unsigned long long use_c = ctime ? ctime : fallback_ft;
    const unsigned long long use_a = atime ? atime : fallback_ft;
    const unsigned long long use_w = wtime ? wtime : fallback_ft;
    out->ftCreationTime.dwLowDateTime = (DWORD)(use_c & 0xFFFFFFFFu);
    out->ftCreationTime.dwHighDateTime = (DWORD)(use_c >> 32);
    out->ftLastAccessTime.dwLowDateTime = (DWORD)(use_a & 0xFFFFFFFFu);
    out->ftLastAccessTime.dwHighDateTime = (DWORD)(use_a >> 32);
    out->ftLastWriteTime.dwLowDateTime = (DWORD)(use_w & 0xFFFFFFFFu);
    out->ftLastWriteTime.dwHighDateTime = (DWORD)(use_w >> 32);
    out->nFileSizeLow = *(unsigned*)(info + 40);
    out->nFileSizeHigh = *(unsigned*)(info + 44);
    return 1;
}

__declspec(dllexport) BOOL GetFileAttributesExW(const wchar_t16* lpFileName, int fInfoLevelId, void* lpFileInformation)
{
    if (lpFileName == (const WCHAR_t*)0 || lpFileInformation == (void*)0 || fInfoLevelId != 0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    char ascii[256];
    const int n = Win32WidePathToNarrow(lpFileName, ascii, (int)sizeof(ascii));
    if (n < 0)
    {
        SetLastError(n == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */
                                               : 123u /* ERROR_INVALID_NAME */);
        return 0;
    }
    return GetFileAttributesExA(ascii, fInfoLevelId, lpFileInformation);
}

__declspec(dllexport) DWORD GetFileAttributesW(const wchar_t16* path)
{
    if (path == (const WCHAR_t*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0xFFFFFFFFu;
    }
    char ascii[256];
    const int n = Win32WidePathToNarrow(path, ascii, (int)sizeof(ascii));
    if (n < 0)
    {
        SetLastError(n == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */
                                               : 123u /* ERROR_INVALID_NAME */);
        return 0xFFFFFFFFu;
    }
    return GetFileAttributesA(ascii);
}

/* SYS_FILE_SET_MODE (245): masked permission-bit update. rdi = path,
 * rsi = path length, rdx = clear_bits, r10 = set_bits. Returns an NT status. */
#ifndef DUETOS_K32_FS_HOST_TEST
static long long SetModeSyscall(const char* kpath, int len, unsigned clear_bits, unsigned set_bits)
{
    long long status;
    register long long r10 __asm__("r10") = (long long)set_bits;
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)245), /* SYS_FILE_SET_MODE */
                       "D"((long long)kpath), "S"((long long)len), "d"((long long)clear_bits), "r"(r10)
                     : "memory");
    return status;
}
#endif

/* SetFileAttributes: FILE_ATTRIBUTE_READONLY is stored as the DuetFS
 * permission bits (clear 0222 / set 0200) through SYS_FILE_SET_MODE and reads
 * back through GetFileAttributes. The syscall runs only when READONLY has to
 * flip, so SetFileAttributes(NORMAL) on a file that is not read-only stays TRUE
 * on every filesystem. A READONLY flip on a filesystem with no mode storage
 * (FAT32, ramfs, ...) fails with ERROR_NOT_SUPPORTED instead of pretending.
 * The mode is metadata only: authority stays capability-based, so a read-only
 * file can still be written. */
// GAP: DuetFS stores no HIDDEN / SYSTEM / ARCHIVE / NOT_CONTENT_INDEXED bits - they are accepted and not stored; revisit if a caller depends on readback.
__declspec(dllexport) BOOL SetFileAttributesA(const char* path, DWORD attrs)
{
    if (path == (const char*)0 || path[0] == '\0')
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    unsigned char info[56];
    char target[256];
    for (unsigned long i = 0; i < sizeof(info); ++i)
        info[i] = 0;
    for (unsigned long i = 0; i < sizeof(target); ++i)
        target[i] = '\0';
    if (!QueryNetworkOpenInfoResolvedA(path, info, target, (int)sizeof(target)) || target[0] == '\0')
    {
        SetLastError(2 /* ERROR_FILE_NOT_FOUND */);
        return 0;
    }
    unsigned clear_bits = 0u;
    unsigned set_bits = 0u;
    if (!k32_plan_attr_update(*(unsigned*)(info + 48), (unsigned)attrs, &clear_bits, &set_bits))
        return 1; /* READONLY is already as requested; the other bits are the GAP above */
    int tlen = 0;
    while (target[tlen] != '\0' && tlen < 255)
        ++tlen;
    const long long st = SetModeSyscall(target, tlen, clear_bits, set_bits);
    if (st == 0)
        return 1;
    SetLastError(k32_set_mode_status_to_win32((unsigned long long)st));
    return 0;
}

__declspec(dllexport) BOOL SetFileAttributesW(const wchar_t16* path, DWORD attrs)
{
    if (path == (const wchar_t16*)0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    char ascii[256];
    const int n = Win32WidePathToNarrow(path, ascii, (int)sizeof(ascii));
    if (n < 0)
    {
        SetLastError(n == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */
                                               : 123u /* ERROR_INVALID_NAME */);
        return 0;
    }
    return SetFileAttributesA(ascii, attrs);
}

/* LockFile / UnlockFile / *Ex — return TRUE without taking a real
 * lock. v0 has a single-process workload model and a single-writer
 * fat32 layer; no two callers are racing for the same range, so a
 * stub success is the correct answer (and matches what NTFS+
 * Windows used to do for advisory locks back when it was a single-
 * user OS). When a real concurrency story arrives — multi-user
 * sandboxing, a sqlite-like workload that genuinely needs byte-
 * range locks — this grows a per-file range table. Until then a
 * Win32 caller that does
 *   LockFile(h, 0, 0, sz_lo, sz_hi);
 *   ... write ...
 *   UnlockFile(h, 0, 0, sz_lo, sz_hi);
 * proceeds cleanly instead of stalling on a STATUS_NOT_IMPLEMENTED
 * upstream of every write call.
 */
__declspec(dllexport) BOOL LockFile(HANDLE h, DWORD off_lo, DWORD off_hi, DWORD len_lo, DWORD len_hi)
{
    (void)h;
    (void)off_lo;
    (void)off_hi;
    (void)len_lo;
    (void)len_hi;
    return 1;
}

__declspec(dllexport) BOOL UnlockFile(HANDLE h, DWORD off_lo, DWORD off_hi, DWORD len_lo, DWORD len_hi)
{
    (void)h;
    (void)off_lo;
    (void)off_hi;
    (void)len_lo;
    (void)len_hi;
    return 1;
}

__declspec(dllexport) BOOL LockFileEx(HANDLE h, DWORD flags, DWORD reserved, DWORD len_lo, DWORD len_hi,
                                      void* lpOverlapped)
{
    (void)h;
    (void)flags;
    (void)reserved;
    (void)len_lo;
    (void)len_hi;
    (void)lpOverlapped;
    return 1;
}

__declspec(dllexport) BOOL UnlockFileEx(HANDLE h, DWORD reserved, DWORD len_lo, DWORD len_hi, void* lpOverlapped)
{
    (void)h;
    (void)reserved;
    (void)len_lo;
    (void)len_hi;
    (void)lpOverlapped;
    return 1;
}

static int CreateDirectoryNormalized(const char* path)
{
    if (path == (const char*)0 || path[0] == '\0')
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    char abs_path[260];
    const char* use_path = path;
    if (Win32PathIsRelativeA(path) && Win32ResolveCanonicalPathA(path, abs_path, (int)sizeof(abs_path)) > 0)
        use_path = abs_path;
    char kpath[256];
    for (unsigned long i = 0; i < sizeof(kpath); ++i)
        kpath[i] = 0;
    if (!NormalizePathA(use_path, kpath, sizeof(kpath), (char*)0, 0))
    {
        SetLastError(206u /* ERROR_FILENAME_EXCED_RANGE */);
        return 0;
    }
    int len = 0;
    while (kpath[len] != '\0' && len < 255)
        ++len;
    while (len > 1 && kpath[len - 1] == '/')
        kpath[--len] = '\0';
    if (len == 0)
    {
        SetLastError(3 /* ERROR_PATH_NOT_FOUND */);
        return 0;
    }
    if (FindPathIsRoot(kpath))
    {
        SetLastError(183 /* ERROR_ALREADY_EXISTS */);
        return 0;
    }
    char disk_kpath[272];
    int disk_len = 0;
    int has_disk_fallback = 0;
    if (!(len >= 6 && kpath[0] == '/' && kpath[1] == 'd' && kpath[2] == 'i' && kpath[3] == 's' && kpath[4] == 'k' &&
          kpath[5] == '/'))
    {
        const char* pfx = (kpath[0] == '/') ? "/disk/0" : "/disk/0/";
        int p = 0;
        while (pfx[p] != '\0' && disk_len < (int)sizeof(disk_kpath) - 1)
            disk_kpath[disk_len++] = pfx[p++];
        for (int j = 0; j < len && disk_len < (int)sizeof(disk_kpath) - 1; ++j)
            disk_kpath[disk_len++] = kpath[j];
        disk_kpath[disk_len] = '\0';
        has_disk_fallback = 1;
    }
    unsigned char info[56];
    for (unsigned long i = 0; i < sizeof(info); ++i)
        info[i] = 0;
    if (QueryAttrsSyscall(kpath, len, info) == 0 ||
        (has_disk_fallback && QueryAttrsSyscall(disk_kpath, disk_len, info) == 0))
    {
        SetLastError(183 /* ERROR_ALREADY_EXISTS */);
        return 0;
    }
    long long st = k32_fs_sys_mkdir(kpath, len);
    if (st != 0 && has_disk_fallback)
        st = k32_fs_sys_mkdir(disk_kpath, disk_len);
    if (st == 0)
    {
        SetLastError(0);
        return 1;
    }
    SetLastError(3 /* ERROR_PATH_NOT_FOUND */);
    return 0;
}

__declspec(dllexport) BOOL CreateDirectoryA(const char* path, void* sec)
{
    (void)sec;
    return CreateDirectoryNormalized(path);
}

__declspec(dllexport) BOOL CreateDirectoryW(const wchar_t16* path, void* sec)
{
    (void)sec;
    if (path == (const wchar_t16*)0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    char apath[256];
    const int n = Win32WidePathToNarrow(path, apath, (int)sizeof(apath));
    if (n < 0)
    {
        SetLastError(n == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */
                                               : 123u /* ERROR_INVALID_NAME */);
        return 0;
    }
    return CreateDirectoryNormalized(apath);
}

__declspec(dllexport) BOOL RemoveDirectoryA(const char* path)
{
    (void)path;
    return 0;
}

__declspec(dllexport) BOOL RemoveDirectoryW(const wchar_t16* path)
{
    (void)path;
    return 0;
}

/* On the write end of a pipe this waits until the other side has read all of
 * it, so that a server can disconnect without losing its reply. Writes to a
 * disk file go through the kernel's file system at once. */
__declspec(dllexport) BOOL FlushFileBuffers(HANDLE h)
{
    if (kernel32_pipe_ext_op(18 /* kWin32ExtPipeFlush */, (unsigned long long)(UINT_PTR)h, 0) == 1)
    {
        SetLastError(109 /* ERROR_BROKEN_PIPE */);
        return 0;
    }
    return 1;
}

/* System-directory queries — all report L"X:\\" (4 chars incl
 * NUL, 3 chars excl NUL). Matches the flat-stub semantics
 * that hello_winapi's sysdir smoke test pins.
 *
 * Signatures:
 *   DWORD  GetTempPathW(DWORD size, LPWSTR buf);      size-first
 *   UINT   GetWindowsDirectoryW(LPWSTR buf, UINT sz); buffer-first
 *   UINT   GetSystemDirectoryW(LPWSTR buf, UINT sz);  buffer-first
 *
 * All return 3 on success (chars written excl NUL) or 4 if
 * the buffer is too small (chars required incl NUL). */

static DWORD write_xcolon_backslash_w(wchar_t16* out, DWORD cap)
{
    if (!out || cap < 4)
        return 4; /* required incl NUL */
    out[0] = 'X';
    out[1] = ':';
    out[2] = '\\';
    out[3] = 0;
    return 3; /* chars excl NUL */
}

static DWORD write_xcolon_backslash_a(char* out, DWORD cap)
{
    if (!out || cap < 4)
        return 4;
    out[0] = 'X';
    out[1] = ':';
    out[2] = '\\';
    out[3] = 0;
    return 3;
}

__declspec(dllexport) DWORD GetTempPathA(DWORD cb, char* out)
{
    return write_xcolon_backslash_a(out, cb);
}

__declspec(dllexport) DWORD GetTempPathW(DWORD cb, wchar_t16* out)
{
    return write_xcolon_backslash_w(out, cb);
}

__declspec(dllexport) UINT GetWindowsDirectoryA(char* out, UINT cb)
{
    return write_xcolon_backslash_a(out, cb);
}

__declspec(dllexport) UINT GetWindowsDirectoryW(wchar_t16* out, UINT cb)
{
    return write_xcolon_backslash_w(out, cb);
}

__declspec(dllexport) UINT GetSystemDirectoryA(char* out, UINT cb)
{
    return write_xcolon_backslash_a(out, cb);
}

__declspec(dllexport) UINT GetSystemDirectoryW(wchar_t16* out, UINT cb)
{
    return write_xcolon_backslash_w(out, cb);
}

__declspec(dllexport) UINT GetSystemWindowsDirectoryW(wchar_t16* out, UINT cb)
{
    return write_xcolon_backslash_w(out, cb);
}

/* GetTempFileNameA / GetTempFileNameW — synthesise a unique
 * "<dir>\<prefix>NNNN.tmp" path. Win32 contract:
 *   - Combine dir + prefix + 4-hex-digit unique-id + ".TMP".
 *   - If `unique == 0`, the impl picks the id (and creates the
 *     file). v0 doesn't actually create the file (the FS layer
 *     above us is FAT32 + ramfs; SYS_FILE_CREATE on a temp dir
 *     isn't a v0 happy path). We just return the constructed
 *     name and the chosen id, leaving file creation to the
 *     caller's CreateFileW path.
 *   - Returns the chosen id (non-zero on success).
 *   - On caller buffer overflow, returns 0.
 *
 * The id rotation is process-local — incrementing static; that
 * matches Win32's implementation enough that consecutive calls
 * produce distinct names. */
static UINT g_temp_unique = 0xA001;

__declspec(dllexport) UINT GetTempFileNameA(const char* dir, const char* prefix, UINT unique, char* out)
{
    if (out == (char*)0)
        return 0;
    UINT id = unique != 0 ? unique : (g_temp_unique++ & 0xFFFF);
    /* Worst case: dir(MAX_PATH-14) + prefix(3) + 4 hex + ".TMP" + NUL.
     * The Win32 spec caps dir + prefix at MAX_PATH-14 chars; we don't
     * enforce the limit beyond a buffer-overflow guard below. */
    int o = 0;
    /* Copy dir. */
    if (dir != (const char*)0)
    {
        while (o < 250 && dir[o] != 0)
        {
            out[o] = dir[o];
            ++o;
        }
    }
    /* Ensure trailing backslash. */
    if (o == 0 || out[o - 1] != '\\')
    {
        if (o >= 250)
            return 0;
        out[o++] = '\\';
    }
    /* Copy prefix (≤ 3 chars). */
    if (prefix != (const char*)0)
    {
        for (int p = 0; p < 3 && prefix[p] != 0; ++p)
        {
            if (o >= 250)
                return 0;
            out[o++] = prefix[p];
        }
    }
    /* 4-hex unique-id. */
    static const char hex[] = "0123456789ABCDEF";
    if (o + 4 > 250)
        return 0;
    out[o++] = hex[(id >> 12) & 0xF];
    out[o++] = hex[(id >> 8) & 0xF];
    out[o++] = hex[(id >> 4) & 0xF];
    out[o++] = hex[id & 0xF];
    /* ".tmp" suffix + NUL. */
    if (o + 5 > 250)
        return 0;
    out[o++] = '.';
    out[o++] = 't';
    out[o++] = 'm';
    out[o++] = 'p';
    out[o] = 0;
    return id;
}

__declspec(dllexport) UINT GetTempFileNameW(const wchar_t16* dir, const wchar_t16* prefix, UINT unique, wchar_t16* out)
{
    if (out == (wchar_t16*)0)
        return 0;
    char abuf[260];
    char aprefix[8];
    char adir[260];
    adir[0] = '\0';
    aprefix[0] = '\0';
    if (dir != (const wchar_t16*)0)
    {
        const int nd = Win32WidePathToNarrow(dir, adir, (int)sizeof(adir));
        if (nd < 0)
        {
            out[0] = 0;
            SetLastError(nd == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */
                                                    : 123u /* ERROR_INVALID_NAME */);
            return 0;
        }
    }
    if (prefix != (const wchar_t16*)0)
    {
        /* Win32 only uses up to the first 3 characters of lpPrefixString,
         * still validate they are representable without lossy masking. */
        wchar_t16 pre3[4];
        int pn = 0;
        while (pn < 3 && prefix[pn] != 0)
        {
            pre3[pn] = prefix[pn];
            ++pn;
        }
        pre3[pn] = 0;
        const int np = Win32WidePathToNarrow(pre3, aprefix, (int)sizeof(aprefix));
        if (np < 0)
        {
            out[0] = 0;
            SetLastError(123u /* ERROR_INVALID_NAME */);
            return 0;
        }
    }
    UINT id = GetTempFileNameA(adir, aprefix, unique, abuf);
    if (id == 0)
    {
        out[0] = 0;
        return 0;
    }
    int i = 0;
    while (i < 259 && abuf[i] != 0)
    {
        out[i] = (wchar_t16)(unsigned char)abuf[i];
        ++i;
    }
    out[i] = 0;
    return id;
}

__declspec(dllexport) DWORD GetCurrentDirectoryA(DWORD cb, char* out)
{
    win32_cwd_ensure_init();
    DWORD len = 0;
    while (g_win32_cwd[len] != '\0')
        ++len;
    DWORD want = len + 1;
    if (!out || cb < want)
        return want;
    for (DWORD i = 0; i < want; ++i)
        out[i] = g_win32_cwd[i];
    return len;
}

__declspec(dllexport) DWORD GetCurrentDirectoryW(DWORD cb, wchar_t16* out)
{
    win32_cwd_ensure_init();
    DWORD len = 0;
    while (g_win32_cwd[len] != '\0')
        ++len;
    DWORD want = len + 1;
    if (!out || cb < want)
        return want;
    for (DWORD i = 0; i < want; ++i)
        out[i] = (wchar_t16)(unsigned char)g_win32_cwd[i];
    return len;
}

__declspec(dllexport) BOOL SetCurrentDirectoryA(const char* path)
{
    if (path == (const char*)0 || path[0] == '\0')
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    win32_cwd_ensure_init();
    char resolved[260];
    int rlen = Win32ResolveCanonicalPathA(path, resolved, (int)sizeof(resolved));
    if (rlen <= 0)
    {
        SetLastError(3 /* ERROR_PATH_NOT_FOUND */);
        return 0;
    }
    DWORD attrs = GetFileAttributesA(resolved);
    if (attrs == 0xFFFFFFFFu)
    {
        SetLastError(3 /* ERROR_PATH_NOT_FOUND */);
        return 0;
    }
    if ((attrs & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) == 0u)
    {
        SetLastError(267 /* ERROR_DIRECTORY */);
        return 0;
    }
    for (int i = 0; i <= rlen && i < 259; ++i)
        g_win32_cwd[i] = resolved[i];
    g_win32_cwd[259] = '\0';
    SetLastError(0);
    return 1;
}

__declspec(dllexport) BOOL SetCurrentDirectoryW(const wchar_t16* path)
{
    if (path == (const wchar_t16*)0 || path[0] == 0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    char abuf[260];
    const int n = Win32WidePathToNarrow(path, abuf, (int)sizeof(abuf));
    if (n < 0)
    {
        SetLastError(n == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */
                                               : 123u /* ERROR_INVALID_NAME */);
        return 0;
    }
    return SetCurrentDirectoryA(abuf);
}

/* GetFullPathNameA — A variant of GetFullPathNameW. Same logic
 * (prepend "X:" to drive-less paths; preserve \\?\ and \\.\ prefixes). */
__declspec(dllexport) DWORD GetFullPathNameA(const char* lpFileName, DWORD nBufferLength, char* lpBuffer,
                                             char** lpFilePart)
{
    if (lpFileName == (const char*)0)
        return 0;
    int srclen = 0;
    while (lpFileName[srclen] != 0)
        ++srclen;
    const int is_extended =
        (srclen >= 4 && (lpFileName[0] == '\\' || lpFileName[0] == '/') &&
         (lpFileName[1] == '\\' || lpFileName[1] == '/') && (lpFileName[2] == '?' || lpFileName[2] == '.') &&
         (lpFileName[3] == '\\' || lpFileName[3] == '/'));
    const int has_drive =
        (srclen >= 2 &&
         ((lpFileName[0] >= 'A' && lpFileName[0] <= 'Z') || (lpFileName[0] >= 'a' && lpFileName[0] <= 'z')) &&
         lpFileName[1] == ':');
    const int starts_sep = (srclen > 0 && (lpFileName[0] == '\\' || lpFileName[0] == '/'));
    const int prefix_len = (is_extended || has_drive) ? 0 : (starts_sep ? 2 : 3);
    DWORD needed = (DWORD)(srclen + 1 + prefix_len);
    if (lpBuffer == (char*)0 || needed > nBufferLength)
        return needed;
    int j = 0;
    if (prefix_len >= 2)
    {
        lpBuffer[j++] = 'X';
        lpBuffer[j++] = ':';
        if (prefix_len == 3)
            lpBuffer[j++] = '\\';
    }
    int last_sep = (prefix_len > 0) ? (j - 1) : -1;
    for (int i = 0; i < srclen; ++i)
    {
        if (lpFileName[i] == '\\' || lpFileName[i] == '/')
            last_sep = j;
        else if (has_drive && i == 1 && lpFileName[1] == ':')
            last_sep = j;
        lpBuffer[j++] = lpFileName[i];
    }
    lpBuffer[j] = 0;
    if (lpFilePart != (char**)0)
    {
        if (last_sep >= 0 && lpBuffer[last_sep + 1] != 0)
            *lpFilePart = lpBuffer + last_sep + 1;
        else
            *lpFilePart = (char*)0;
    }
    return (DWORD)j;
}

/* GetDiskFreeSpaceA / GetDiskFreeSpaceW — pre-2GB style disk space
 * query. Returns canned ramfs-friendly geometry: 4-sector clusters,
 * 512-byte sectors, 256k free / 512k total clusters (= ~512 MiB
 * free / ~1 GiB total). Win32 callers comparing TotalNumberOfClusters
 * non-zero or doing their own multiplication land on a sane result. */
__declspec(dllexport) BOOL GetDiskFreeSpaceA(const char* lpRootPathName, DWORD* lpSectorsPerCluster,
                                             DWORD* lpBytesPerSector, DWORD* lpNumberOfFreeClusters,
                                             DWORD* lpTotalNumberOfClusters)
{
    (void)lpRootPathName;
    if (lpSectorsPerCluster)
        *lpSectorsPerCluster = 4;
    if (lpBytesPerSector)
        *lpBytesPerSector = 512;
    if (lpNumberOfFreeClusters)
        *lpNumberOfFreeClusters = 262144;
    if (lpTotalNumberOfClusters)
        *lpTotalNumberOfClusters = 524288;
    return 1;
}

__declspec(dllexport) BOOL GetDiskFreeSpaceW(const wchar_t16* lpRootPathName, DWORD* lpSectorsPerCluster,
                                             DWORD* lpBytesPerSector, DWORD* lpNumberOfFreeClusters,
                                             DWORD* lpTotalNumberOfClusters)
{
    (void)lpRootPathName;
    return GetDiskFreeSpaceA((const char*)0, lpSectorsPerCluster, lpBytesPerSector, lpNumberOfFreeClusters,
                             lpTotalNumberOfClusters);
}

/* GetVolumeInformationA/W — name "DuetOS", serial 0xDEADBEEF,
 * max component 255, FAT32-equivalent flags (CASE_PRESERVED |
 * UNICODE_ON_DISK), filesystem name "FAT32" (matches the underlying
 * `Fat32Format` primitive). All output pointers are optional in
 * Win32; respect that. */
#define FS_CASE_SENSITIVE_SEARCH 0x00000001
#define FS_CASE_IS_PRESERVED 0x00000002
#define FS_UNICODE_STORED_ON_DISK 0x00000004
#define FS_VOL_IS_COMPRESSED 0x00008000

__declspec(dllexport) BOOL GetVolumeInformationA(const char* lpRootPathName, char* lpVolumeNameBuffer,
                                                 DWORD nVolumeNameSize, DWORD* lpVolumeSerialNumber,
                                                 DWORD* lpMaximumComponentLength, DWORD* lpFileSystemFlags,
                                                 char* lpFileSystemNameBuffer, DWORD nFileSystemNameSize)
{
    (void)lpRootPathName;
    static const char vol_name[] = "DuetOS";
    static const char fs_name[] = "FAT32";
    if (lpVolumeNameBuffer && nVolumeNameSize > 0)
    {
        DWORD i = 0;
        for (; i < nVolumeNameSize - 1 && vol_name[i] != 0; ++i)
            lpVolumeNameBuffer[i] = vol_name[i];
        lpVolumeNameBuffer[i] = 0;
    }
    if (lpVolumeSerialNumber)
        *lpVolumeSerialNumber = 0xDEADBEEFu;
    if (lpMaximumComponentLength)
        *lpMaximumComponentLength = 255;
    if (lpFileSystemFlags)
        *lpFileSystemFlags = FS_CASE_IS_PRESERVED | FS_UNICODE_STORED_ON_DISK;
    if (lpFileSystemNameBuffer && nFileSystemNameSize > 0)
    {
        DWORD i = 0;
        for (; i < nFileSystemNameSize - 1 && fs_name[i] != 0; ++i)
            lpFileSystemNameBuffer[i] = fs_name[i];
        lpFileSystemNameBuffer[i] = 0;
    }
    return 1;
}

__declspec(dllexport) BOOL GetVolumeInformationW(const wchar_t16* lpRootPathName, wchar_t16* lpVolumeNameBuffer,
                                                 DWORD nVolumeNameSize, DWORD* lpVolumeSerialNumber,
                                                 DWORD* lpMaximumComponentLength, DWORD* lpFileSystemFlags,
                                                 wchar_t16* lpFileSystemNameBuffer, DWORD nFileSystemNameSize)
{
    (void)lpRootPathName;
    static const char vol_name[] = "DuetOS";
    static const char fs_name[] = "FAT32";
    if (lpVolumeNameBuffer && nVolumeNameSize > 0)
    {
        DWORD i = 0;
        for (; i < nVolumeNameSize - 1 && vol_name[i] != 0; ++i)
            lpVolumeNameBuffer[i] = (wchar_t16)(unsigned char)vol_name[i];
        lpVolumeNameBuffer[i] = 0;
    }
    if (lpVolumeSerialNumber)
        *lpVolumeSerialNumber = 0xDEADBEEFu;
    if (lpMaximumComponentLength)
        *lpMaximumComponentLength = 255;
    if (lpFileSystemFlags)
        *lpFileSystemFlags = FS_CASE_IS_PRESERVED | FS_UNICODE_STORED_ON_DISK;
    if (lpFileSystemNameBuffer && nFileSystemNameSize > 0)
    {
        DWORD i = 0;
        for (; i < nFileSystemNameSize - 1 && fs_name[i] != 0; ++i)
            lpFileSystemNameBuffer[i] = (wchar_t16)(unsigned char)fs_name[i];
        lpFileSystemNameBuffer[i] = 0;
    }
    return 1;
}

/* Process32First/Next — report empty process list. The
 * existing flat stubs are registered under ntdll's NOT_IMPL
 * tier; for completeness let's add these so PE startup
 * snapshots don't error. */
__declspec(dllexport) HANDLE CreateToolhelp32Snapshot(DWORD flags, DWORD pid)
{
    (void)flags;
    (void)pid;
    /* Return a non-INVALID sentinel so callers Close it later
     * (CloseHandle on an unknown handle is already a no-op). */
    return (HANDLE)0x1001;
}

__declspec(dllexport) BOOL Process32FirstW(HANDLE h, void* entry)
{
    (void)h;
    (void)entry;
    return 0; /* Empty snapshot */
}

__declspec(dllexport) BOOL Process32NextW(HANDLE h, void* entry)
{
    (void)h;
    (void)entry;
    return 0;
}

__declspec(dllexport) BOOL Process32First(HANDLE h, void* entry)
{
    return Process32FirstW(h, entry);
}

__declspec(dllexport) BOOL Process32Next(HANDLE h, void* entry)
{
    return Process32NextW(h, entry);
}

/* OpenProcess is implemented further up — old "access denied" stub
 * removed in v19 favour of the pseudo-handle return. */

__declspec(dllexport) BOOL GenerateConsoleCtrlEvent(DWORD event, DWORD group)
{
    (void)event;
    (void)group;
    return 0;
}

/* GlobalAlloc / LocalAlloc family. Deprecated Win32 heap APIs
 * still used by old clipboard / OLE code. v0 routes both through
 * SYS_HEAP_ALLOC (=11) and SYS_HEAP_FREE (=12). Flags ignored;
 * every block behaves like GMEM_FIXED so Lock/Unlock are
 * pass-through. GMEM_ZEROINIT (0x0040) is honoured — zeros the
 * buffer before returning. */
#define GMEM_ZEROINIT 0x0040u

__declspec(dllexport) HANDLE GlobalAlloc(UINT flags, SIZE_T cb)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)11), "D"((long long)cb) : "memory");
    if (rv != 0 && (flags & GMEM_ZEROINIT))
    {
        unsigned char* p = (unsigned char*)rv;
        for (SIZE_T i = 0; i < cb; ++i)
            p[i] = 0;
    }
    return (HANDLE)rv;
}

__declspec(dllexport) HANDLE GlobalReAlloc(HANDLE h, SIZE_T cb, UINT flags)
{
    (void)flags;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)15), /* SYS_HEAP_REALLOC */
                       "D"((long long)(unsigned long long)h), "S"((long long)cb)
                     : "memory");
    return (HANDLE)rv;
}

__declspec(dllexport) HANDLE GlobalFree(HANDLE h)
{
    if (h == (HANDLE)0)
        return (HANDLE)0;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12), "D"((long long)(unsigned long long)h)
                     : "memory");
    return (HANDLE)0; /* GlobalFree returns NULL on success. */
}

__declspec(dllexport) void* GlobalLock(HANDLE h)
{
    /* GMEM_FIXED → handle == pointer. */
    return (void*)h;
}

__declspec(dllexport) BOOL GlobalUnlock(HANDLE h)
{
    /* Lock counts are not tracked (handle == pointer), so the count is
     * always 0 after an unlock: Win32 reports that as FALSE with
     * GetLastError() == NO_ERROR. TRUE would mean "still locked". */
    (void)h;
    SetLastError(0u /* NO_ERROR */);
    return 0;
}

__declspec(dllexport) SIZE_T GlobalSize(HANDLE h)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)14), /* SYS_HEAP_SIZE */
                       "D"((long long)(unsigned long long)h)
                     : "memory");
    return (SIZE_T)rv;
}

__declspec(dllexport) UINT GlobalFlags(HANDLE h)
{
    (void)h;
    return 0;
}

/* Local* — same shape as Global*. */
__declspec(dllexport) HANDLE LocalAlloc(UINT flags, SIZE_T cb)
{
    return GlobalAlloc(flags, cb);
}

__declspec(dllexport) HANDLE LocalReAlloc(HANDLE h, SIZE_T cb, UINT flags)
{
    return GlobalReAlloc(h, cb, flags);
}

__declspec(dllexport) HANDLE LocalFree(HANDLE h)
{
    return GlobalFree(h);
}

__declspec(dllexport) void* LocalLock(HANDLE h)
{
    return GlobalLock(h);
}

__declspec(dllexport) BOOL LocalUnlock(HANDLE h)
{
    return GlobalUnlock(h);
}

__declspec(dllexport) SIZE_T LocalSize(HANDLE h)
{
    return GlobalSize(h);
}

__declspec(dllexport) UINT LocalFlags(HANDLE h)
{
    return GlobalFlags(h);
}

/* Affinity / CPU info — single-CPU; both masks are 1. */
__declspec(dllexport) BOOL GetProcessAffinityMask(HANDLE proc, unsigned long long* proc_mask,
                                                  unsigned long long* sys_mask)
{
    (void)proc;
    if (proc_mask)
        *proc_mask = 1;
    if (sys_mask)
        *sys_mask = 1;
    return 1;
}

__declspec(dllexport) BOOL SetProcessAffinityMask(HANDLE proc, unsigned long long mask)
{
    (void)proc;
    (void)mask;
    return 1;
}

__declspec(dllexport) unsigned long long SetThreadAffinityMask(HANDLE thread, unsigned long long mask)
{
    (void)thread;
    (void)mask;
    return 1;
}

__declspec(dllexport) DWORD GetActiveProcessorCount(unsigned short group)
{
    (void)group;
    return 1;
}

__declspec(dllexport) unsigned short GetActiveProcessorGroupCount(void)
{
    return 1;
}

/* SetThreadDescription / GetThreadDescription — Windows 10
 * thread-naming surface. Many modern apps (Edge, Chrome, .NET
 * runtimes) call these at thread spawn for diagnostic naming.
 * v0 stores the name in a process-local 16-slot table keyed by
 * the supplied thread handle (the low 32 bits — usually a TID).
 * Cross-thread reads work; cross-process reads do not (the
 * table is per-process). Returns S_OK on success. */
typedef long HRESULT; /* signed 32-bit; 0 = S_OK; high bit = failure. */
#define WIN32_THREAD_NAME_SLOTS 16
#define WIN32_THREAD_NAME_LEN 64

typedef struct Win32ThreadNameSlot
{
    int in_use;
    unsigned long long handle_key;
    wchar_t16 name[WIN32_THREAD_NAME_LEN];
} Win32ThreadNameSlot;

static Win32ThreadNameSlot g_thread_names[WIN32_THREAD_NAME_SLOTS];

static void win32_wname_copy(const wchar_t16* src, wchar_t16* dst, int cap)
{
    int i = 0;
    if (src)
    {
        for (; src[i] && i < cap - 1; ++i)
            dst[i] = src[i];
    }
    dst[i] = 0;
}

__declspec(dllexport) HRESULT SetThreadDescription(HANDLE thread, const wchar_t16* name)
{
    unsigned long long key = (unsigned long long)thread;
    /* GetCurrentThread pseudo-handle (-2) → caller's TID. */
    if (thread == (HANDLE)(long long)-2 || thread == (HANDLE)0)
        key = (unsigned long long)syscall_get_tid();
    int free_idx = -1;
    for (int i = 0; i < WIN32_THREAD_NAME_SLOTS; ++i)
    {
        if (g_thread_names[i].in_use && g_thread_names[i].handle_key == key)
        {
            win32_wname_copy(name, g_thread_names[i].name, WIN32_THREAD_NAME_LEN);
            return 0; /* S_OK */
        }
        if (!g_thread_names[i].in_use && free_idx < 0)
            free_idx = i;
    }
    if (free_idx < 0)
        return 0; /* Table full — no harm; pretend success. */
    g_thread_names[free_idx].in_use = 1;
    g_thread_names[free_idx].handle_key = key;
    win32_wname_copy(name, g_thread_names[free_idx].name, WIN32_THREAD_NAME_LEN);
    return 0;
}

/* GetThreadDescription — caller owns the returned buffer; Win32
 * uses LocalAlloc internally and the caller LocalFrees. v0
 * routes through SYS_HEAP_ALLOC (=11) for the same lifetime. */
__declspec(dllexport) HRESULT GetThreadDescription(HANDLE thread, wchar_t16** out_name)
{
    if (out_name == (wchar_t16**)0)
        return 0x80070057UL; /* E_INVALIDARG */
    *out_name = (wchar_t16*)0;
    unsigned long long key = (unsigned long long)thread;
    if (thread == (HANDLE)(long long)-2 || thread == (HANDLE)0)
        key = (unsigned long long)syscall_get_tid();
    const wchar_t16* found = (const wchar_t16*)0;
    for (int i = 0; i < WIN32_THREAD_NAME_SLOTS; ++i)
    {
        if (g_thread_names[i].in_use && g_thread_names[i].handle_key == key)
        {
            found = g_thread_names[i].name;
            break;
        }
    }
    /* Name length + NUL. Allocate via SYS_HEAP_ALLOC. */
    int len = 0;
    if (found)
    {
        while (found[len])
            ++len;
    }
    long long rv;
    long long bytes = (long long)((len + 1) * (long long)sizeof(wchar_t16));
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)11), "D"(bytes) : "memory");
    if (rv == 0)
        return 0x8007000EUL; /* E_OUTOFMEMORY */
    wchar_t16* buf = (wchar_t16*)rv;
    for (int i = 0; i < len; ++i)
        buf[i] = found[i];
    buf[len] = 0;
    *out_name = buf;
    return 0;
}

/* GetSystemInfo / GetNativeSystemInfo — populate SYSTEM_INFO
 * (48 bytes). Apps query this for page size + processor count. */
__declspec(dllexport) void GetSystemInfo(void* info)
{
    if (!info)
        return;
    unsigned char* p = (unsigned char*)info;
    for (int i = 0; i < 48; ++i)
        p[i] = 0;
    *((unsigned short*)&p[0]) = 9; /* PROCESSOR_ARCHITECTURE_AMD64 */
    *((DWORD*)&p[4]) = 4096;
    *((unsigned long long*)&p[8]) = 0x10000ULL;
    *((unsigned long long*)&p[16]) = 0x7FFFFFFEFFFFULL;
    *((unsigned long long*)&p[24]) = 1;
    *((DWORD*)&p[32]) = 1;
    *((DWORD*)&p[36]) = 8664; /* PROCESSOR_AMD_X8664 */
    *((DWORD*)&p[40]) = 65536;
}

__declspec(dllexport) void GetNativeSystemInfo(void* info)
{
    GetSystemInfo(info);
}

/* Windows version reporting — claim Windows 10 build 19041
 * (matches the registry stub in advapi32). */
__declspec(dllexport) DWORD GetVersion(void)
{
    /* Layout: low 8 bits major (10), bits 8..15 minor (0),
     * high 16 bits build (19041) — but the high bit is set on
     * NT-based versions, so flip bit 31. */
    return 0x4A6100AAu;
}

__declspec(dllexport) BOOL GetVersionExA(void* info)
{
    if (!info)
        return 0;
    DWORD* p = (DWORD*)info;
    if (p[0] < 148)
        return 0;
    p[1] = 10;
    p[2] = 0;
    p[3] = 19041;
    p[4] = 2; /* VER_PLATFORM_WIN32_NT */
    /* szCSDVersion left untouched — matches the kernel32 thunk
       fast-path. Caller is expected to zero-init the struct. */
    return 1;
}

__declspec(dllexport) BOOL GetVersionExW(void* info)
{
    if (!info)
        return 0;
    DWORD* p = (DWORD*)info;
    if (p[0] < 276)
        return 0;
    p[1] = 10;
    p[2] = 0;
    p[3] = 19041;
    p[4] = 2;
    /* szCSDVersion left untouched — matches the kernel32 thunk
       fast-path. Caller is expected to zero-init the struct. */
    return 1;
}

#endif /* !DUETOS_VERIFY_VERSION_IMPL_ONLY && !DUETOS_WAVE25_HOST_TEST */

#ifndef DUETOS_WAVE25_HOST_TEST
#ifdef DUETOS_VERIFY_VERSION_IMPL_ONLY
typedef unsigned int DWORD;
typedef int BOOL;
#endif

/* Pure OSVERSIONINFOEXW verification against DuetOS's reported Windows 10
 * version (10.0 build 19041, VER_PLATFORM_WIN32_NT, suite 0,
 * VER_NT_WORKSTATION = 1 — matching GetVersionExA/W and ntdll!RtlGetVersion).
 * Separated from SetLastError so tests/host/test_win32_verify_version.cpp
 * exercises this exact implementation without executing ring-3 `int $0x80`. */
#define DUET_VER_MINORVERSION 0x00000001u
#define DUET_VER_MAJORVERSION 0x00000002u
#define DUET_VER_BUILDNUMBER 0x00000004u
#define DUET_VER_PLATFORMID 0x00000008u
#define DUET_VER_SERVICEPACKMINOR 0x00000010u
#define DUET_VER_SERVICEPACKMAJOR 0x00000020u
#define DUET_VER_SUITENAME 0x00000040u
#define DUET_VER_PRODUCT_TYPE 0x00000080u
#define DUET_VER_ALL_TYPES 0x000000FFu
#define DUET_VER_EX_TYPES 0x000000F0u

#define DUET_VER_EQUAL 1u
#define DUET_VER_GREATER 2u
#define DUET_VER_GREATER_EQUAL 3u
#define DUET_VER_LESS 4u
#define DUET_VER_LESS_EQUAL 5u
#define DUET_VER_AND 6u
#define DUET_VER_OR 7u

#define DUET_OS_MAJOR_VERSION 10u
#define DUET_OS_MINOR_VERSION 0u
#define DUET_OS_BUILD_NUMBER 19041u
#define DUET_OS_PLATFORM_ID 2u /* VER_PLATFORM_WIN32_NT */
#define DUET_OS_SP_MAJOR 0u
#define DUET_OS_SP_MINOR 0u
#define DUET_OS_SUITE_MASK 0u
#define DUET_OS_PRODUCT_TYPE 1u /* VER_NT_WORKSTATION */

#define DUET_ERROR_INVALID_PARAMETER 87u
#define DUET_ERROR_OLD_WIN_VERSION 1150u

static unsigned int duet_ver_read_u32(const unsigned char* p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8u) | ((unsigned int)p[2] << 16u) | ((unsigned int)p[3] << 24u);
}

static unsigned int duet_ver_read_u16(const unsigned char* p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8u);
}

static int duet_ver_cmp_scalar(unsigned int actual, unsigned int req, unsigned int cond)
{
    switch (cond)
    {
    case DUET_VER_EQUAL:
        return actual == req;
    case DUET_VER_GREATER:
        return actual > req;
    case DUET_VER_GREATER_EQUAL:
        return actual >= req;
    case DUET_VER_LESS:
        return actual < req;
    case DUET_VER_LESS_EQUAL:
        return actual <= req;
    default:
        return 0;
    }
}

static unsigned long long duet_ver_set_condition_mask(unsigned long long cond_mask, DWORD type_mask,
                                                      unsigned char condition)
{
    const unsigned long long cond = (unsigned long long)(condition & 0x07u);
    if (type_mask == 0u || cond == 0u)
        return cond_mask;
    for (unsigned shift_index = 0u; shift_index < 8u; ++shift_index)
    {
        if ((type_mask & (1u << shift_index)) == 0u)
            continue;
        const unsigned shift = shift_index * 3u;
        cond_mask = (cond_mask & ~(7ULL << shift)) | (cond << shift);
        break; /* only the lowest set type bit is assigned */
    }
    return cond_mask;
}

static BOOL duet_verify_version_info_w_eval(const void* info, DWORD type_mask, unsigned long long cond_mask,
                                            DWORD* out_last_error)
{
    DWORD dummy_err = 0u;
    DWORD* err_out = (out_last_error != (DWORD*)0) ? out_last_error : &dummy_err;

    if (info == (const void*)0 || type_mask == 0u || (type_mask & ~DUET_VER_ALL_TYPES) != 0u)
    {
        *err_out = DUET_ERROR_INVALID_PARAMETER;
        return 0;
    }

    const unsigned char* raw = (const unsigned char*)info;
    const unsigned int struct_size = duet_ver_read_u32(raw + 0u);
    if (struct_size < 276u || ((type_mask & DUET_VER_EX_TYPES) != 0u && struct_size < 284u))
    {
        *err_out = DUET_ERROR_INVALID_PARAMETER;
        return 0;
    }

    /* Validate all condition slots before comparing fields. */
    for (unsigned shift_index = 0u; shift_index < 8u; ++shift_index)
    {
        const unsigned int bit = 1u << shift_index;
        if ((type_mask & bit) == 0u)
            continue;
        const unsigned int cond = (unsigned int)((cond_mask >> (shift_index * 3u)) & 0x07u);
        if (bit == DUET_VER_SUITENAME)
        {
            if (cond != DUET_VER_AND && cond != DUET_VER_OR)
            {
                *err_out = DUET_ERROR_INVALID_PARAMETER;
                return 0;
            }
        }
        else if (cond < DUET_VER_EQUAL || cond > DUET_VER_LESS_EQUAL)
        {
            *err_out = DUET_ERROR_INVALID_PARAMETER;
            return 0;
        }
    }

    /* Evaluate (Major, Minor, ServicePackMajor, ServicePackMinor) as a coupled
     * lexicographical tuple per Win32 VerifyVersionInfoW semantics so e.g.
     * 10.0 >= 6.3 succeeds on Major (10 > 6) without failing Minor (0 < 3). */
    static const unsigned int kTupleBits[4] = {
        DUET_VER_MAJORVERSION,
        DUET_VER_MINORVERSION,
        DUET_VER_SERVICEPACKMAJOR,
        DUET_VER_SERVICEPACKMINOR,
    };
    static const unsigned int kTupleShifts[4] = {1u, 0u, 5u, 4u};
    const unsigned int actual_tuple[4] = {
        DUET_OS_MAJOR_VERSION,
        DUET_OS_MINOR_VERSION,
        DUET_OS_SP_MAJOR,
        DUET_OS_SP_MINOR,
    };
    const unsigned int req_tuple[4] = {
        duet_ver_read_u32(raw + 4u),
        duet_ver_read_u32(raw + 8u),
        (struct_size >= 284u) ? duet_ver_read_u16(raw + 276u) : 0u,
        (struct_size >= 284u) ? duet_ver_read_u16(raw + 278u) : 0u,
    };

    int tuple_decided = 0;
    int need_strict = 0;
    for (unsigned i = 0u; i < 4u; ++i)
    {
        if ((type_mask & kTupleBits[i]) == 0u)
            continue;
        const unsigned int cond = (unsigned int)((cond_mask >> (kTupleShifts[i] * 3u)) & 0x07u);
        if (cond == DUET_VER_GREATER || cond == DUET_VER_LESS)
            need_strict = 1;
        if (!duet_ver_cmp_scalar(actual_tuple[i], req_tuple[i], cond))
        {
            if (actual_tuple[i] != req_tuple[i] || (cond != DUET_VER_GREATER && cond != DUET_VER_LESS))
            {
                *err_out = DUET_ERROR_OLD_WIN_VERSION;
                return 0;
            }
        }
        else if (actual_tuple[i] != req_tuple[i] && cond != DUET_VER_EQUAL)
        {
            tuple_decided = 1;
            break;
        }
    }
    if (!tuple_decided && need_strict)
    {
        *err_out = DUET_ERROR_OLD_WIN_VERSION;
        return 0;
    }

    if ((type_mask & DUET_VER_BUILDNUMBER) != 0u)
    {
        const unsigned int cond = (unsigned int)((cond_mask >> (2u * 3u)) & 0x07u);
        if (!duet_ver_cmp_scalar(DUET_OS_BUILD_NUMBER, duet_ver_read_u32(raw + 12u), cond))
        {
            *err_out = DUET_ERROR_OLD_WIN_VERSION;
            return 0;
        }
    }

    if ((type_mask & DUET_VER_PLATFORMID) != 0u)
    {
        const unsigned int cond = (unsigned int)((cond_mask >> (3u * 3u)) & 0x07u);
        if (!duet_ver_cmp_scalar(DUET_OS_PLATFORM_ID, duet_ver_read_u32(raw + 16u), cond))
        {
            *err_out = DUET_ERROR_OLD_WIN_VERSION;
            return 0;
        }
    }

    if ((type_mask & DUET_VER_SUITENAME) != 0u)
    {
        const unsigned int cond = (unsigned int)((cond_mask >> (6u * 3u)) & 0x07u);
        const unsigned int req_suite = duet_ver_read_u16(raw + 280u);
        if (cond == DUET_VER_AND)
        {
            if ((DUET_OS_SUITE_MASK & req_suite) != req_suite)
            {
                *err_out = DUET_ERROR_OLD_WIN_VERSION;
                return 0;
            }
        }
        else if (req_suite != 0u && (DUET_OS_SUITE_MASK & req_suite) == 0u)
        {
            *err_out = DUET_ERROR_OLD_WIN_VERSION;
            return 0;
        }
    }

    if ((type_mask & DUET_VER_PRODUCT_TYPE) != 0u)
    {
        const unsigned int cond = (unsigned int)((cond_mask >> (7u * 3u)) & 0x07u);
        const unsigned int req_product = (unsigned int)raw[282];
        if (!duet_ver_cmp_scalar(DUET_OS_PRODUCT_TYPE, req_product, cond))
        {
            *err_out = DUET_ERROR_OLD_WIN_VERSION;
            return 0;
        }
    }

    return 1;
}

#ifndef DUETOS_VERIFY_VERSION_IMPL_ONLY
__declspec(dllexport) BOOL VerifyVersionInfoW(void* info, DWORD type_mask, unsigned long long cond_mask)
{
    DWORD err = 0u;
    const BOOL ok = duet_verify_version_info_w_eval(info, type_mask, cond_mask, &err);
    if (!ok)
        SetLastError(err);
    return ok;
}

/* VerSetConditionMask — build the condition mask VerifyVersionInfo
 * consumes. Clears and sets the 3-bit slot for the lowest set bit of
 * `type_mask` per Windows VER_SET_CONDITION semantics. */
__declspec(dllexport) unsigned long long VerSetConditionMask(unsigned long long cond_mask, DWORD type_mask,
                                                             unsigned char condition)
{
    return duet_ver_set_condition_mask(cond_mask, type_mask, condition);
}

/* CheckRemoteDebuggerPresent — always FALSE. */
__declspec(dllexport) BOOL CheckRemoteDebuggerPresent(HANDLE p, BOOL* present)
{
    (void)p;
    if (present != (BOOL*)0)
        *present = 0;
    return 1;
}

/* GetProcessId / GetThreadId — return the current process / thread
 * id regardless of the input handle. v0 doesn't track foreign-
 * process or foreign-thread identities, so the contract is "for any
 * handle that names this process, return GetCurrentProcessId(); for
 * any handle that names a thread of this process, return
 * GetCurrentThreadId()." That's the case the smoke tests exercise
 * (GetCurrentProcess() pseudo-handle = -1, GetCurrentThread() = -2).
 *
 * Fix history: the previous impl wired these to the wrong syscall
 * numbers — 5 (SYS_READ, path-based file read) and 6 (SYS_DROPCAPS).
 * Both clobber-checked their caller's caps and returned -1 on every
 * v0 PE, breaking [debug_smoke] GetProcessId == self / GetThreadId
 * == self. The correct paths are SYS_GETPROCID (= 8) for the pid
 * and SYS_GETPID (= 1) for the scheduler task id, mirroring
 * GetCurrentProcessId / GetCurrentThreadId. */
extern unsigned long NtQueryInformationProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass,
                                               void* ProcessInformation, ULONG ProcessInformationLength,
                                               ULONG* ReturnLength);

__declspec(dllexport) DWORD GetProcessId(HANDLE p)
{
    /* A process handle is (generation << 12) | (0x700 + slot): report the
     * pid it refers to. Anything else reports the caller's own pid. */
    const unsigned long long h = (unsigned long long)p;
    if (duet_is_process_handle(h))
    {
        unsigned long long info[6]; /* PROCESS_BASIC_INFORMATION; [4] = UniqueProcessId */
        ULONG got = 0;
        if (NtQueryInformationProcess(p, 0, info, (ULONG)sizeof(info), &got) != 0)
        {
            SetLastError(6u /* ERROR_INVALID_HANDLE */);
            return 0;
        }
        return (DWORD)info[4];
    }
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)8) : "memory");
    return (DWORD)rv;
}

__declspec(dllexport) DWORD GetThreadId(HANDLE t)
{
    (void)t;
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)1) : "memory");
    return (DWORD)rv;
}

/* AddVectoredExceptionHandler / RemoveVectoredExceptionHandler —
 * Windows keeps the VEH chain in ntdll; kernel32 is a forwarder.
 * We can't emit a PE forwarder, and kernel32 doesn't import ntdll,
 * so resolve ntdll's Rtl{Add,Remove}VectoredExceptionHandler at
 * call time via the loader syscalls (SYS_DLL_BASE_BY_NAME = 172,
 * SYS_DLL_PROC_ADDRESS = 57) and tail through. Resolution is
 * cached after the first successful lookup. */
static void* k32_resolve_ntdll(const char* name, unsigned long name_len)
{
    static const char k_ntdll[] = "ntdll";
    long long base;
    __asm__ volatile("int $0x80"
                     : "=a"(base)
                     : "a"((long long)172), "D"((long long)(unsigned long long)k_ntdll), "S"((long long)5)
                     : "memory");
    if (base == 0)
        return (void*)0;
    long long fn;
    __asm__ volatile("int $0x80"
                     : "=a"(fn)
                     : "a"((long long)57), "D"(base), "S"((long long)(unsigned long long)name)
                     : "memory");
    (void)name_len;
    return (void*)(unsigned long long)fn;
}

typedef void*(__attribute__((ms_abi)) * k32_add_veh_t)(unsigned long, void*);
typedef unsigned long(__attribute__((ms_abi)) * k32_rm_veh_t)(void*);

__declspec(dllexport) void* AddVectoredExceptionHandler(unsigned long first, void* h)
{
    static k32_add_veh_t fn;
    if (fn == (k32_add_veh_t)0)
        fn = (k32_add_veh_t)k32_resolve_ntdll("RtlAddVectoredExceptionHandler", 30);
    if (fn == (k32_add_veh_t)0)
        return (void*)0;
    return fn(first, h);
}

__declspec(dllexport) unsigned long RemoveVectoredExceptionHandler(void* h)
{
    static k32_rm_veh_t fn;
    if (fn == (k32_rm_veh_t)0)
        fn = (k32_rm_veh_t)k32_resolve_ntdll("RtlRemoveVectoredExceptionHandler", 33);
    if (fn == (k32_rm_veh_t)0)
        return 0;
    return fn(h);
}

/* GetThreadPriorityBoost — TRUE, no boost. */
__declspec(dllexport) BOOL GetThreadPriorityBoost(HANDLE t, BOOL* disabled)
{
    (void)t;
    if (disabled != (BOOL*)0)
        *disabled = 0;
    return 1;
}

/* GetConsoleProcessList — 1 entry. */
__declspec(dllexport) DWORD GetConsoleProcessList(DWORD* pids, DWORD count)
{
    if (pids != (DWORD*)0 && count >= 1)
        pids[0] = GetProcessId((HANDLE)(long long)-1);
    return 1;
}

/* PathCanonicalizeW — collapse "..". */
__declspec(dllexport) BOOL PathCanonicalizeW(wchar_t16* dst, const wchar_t16* src)
{
    if (dst == (wchar_t16*)0 || src == (const WCHAR_t*)0)
        return 0;
    /* Simple v0: copy everything, then collapse "\\..\\X" → "\\X". */
    int j = 0;
    int i = 0;
    while (src[i] != 0)
        dst[j++] = src[i++];
    dst[j] = 0;
    /* One pass: search for "\\..\\". When found, back up to the prior '\\'. */
    int k = 0;
    while (k + 3 < j)
    {
        if (dst[k] == '\\' && dst[k + 1] == '.' && dst[k + 2] == '.' && dst[k + 3] == '\\')
        {
            int back = k;
            while (back > 0 && dst[back - 1] != '\\')
                --back;
            if (back > 0)
                --back; /* Skip the leading '\\' too. */
            int shift = (k + 3) - back;
            for (int m = back; m + shift <= j; ++m)
                dst[m] = dst[m + shift];
            j -= shift;
            k = back > 0 ? back - 1 : 0;
        }
        else
            ++k;
    }
    dst[j] = 0;
    return 1;
}

/* PathRenameExtensionW — replace extension. */
__declspec(dllexport) BOOL PathRenameExtensionW(wchar_t16* path, const wchar_t16* new_ext)
{
    if (path == (wchar_t16*)0 || new_ext == (const WCHAR_t*)0)
        return 0;
    int n = 0;
    while (path[n] != 0)
        ++n;
    int dot = -1;
    for (int i = n - 1; i >= 0; --i)
    {
        if (path[i] == '.')
        {
            dot = i;
            break;
        }
        if (path[i] == '\\' || path[i] == '/')
            break;
    }
    int trim = (dot >= 0) ? dot : n;
    int j = 0;
    while (new_ext[j] != 0)
    {
        path[trim + j] = new_ext[j];
        ++j;
    }
    path[trim + j] = 0;
    return 1;
}

/* GetMaximumProcessorCount — was missing while GetActiveProcessorCount
 * + GetTempFileNameW already live earlier in the file. */
__declspec(dllexport) DWORD GetMaximumProcessorCount(unsigned short group)
{
    (void)group;
    return 1;
}

/* ------------------------------------------------------------------
 * Path resolution — SearchPathW / GetLongPathNameW /
 * GetVolumePathNameW.
 *
 * These three are the highest-demand path helpers among the x64
 * System32 binaries and all three are answerable on DuetOS today:
 * we have a real GetFileAttributesW to probe with, a real current
 * directory, and a drive-letter namespace with no mount points
 * below the root.
 * ------------------------------------------------------------------ */

/* Owned by kernel32_env.c. */
__declspec(dllexport) DWORD GetEnvironmentVariableW(const wchar_t16* name, wchar_t16* buf, DWORD size);
__declspec(dllexport) DWORD GetModuleFileNameW(HANDLE hModule, wchar_t16* buf, DWORD nSize);

static int pathw_len(const wchar_t16* s)
{
    int n = 0;
    while (s[n] != 0)
        ++n;
    return n;
}

static int pathw_is_sep(wchar_t16 c)
{
    return c == '\\' || c == '/';
}

/* Append `src` to `dst` at `pos`, capped at `cap` code units
 * (terminator included). Returns the new position, or -1 if it
 * would overflow. */
static int pathw_append(wchar_t16* dst, int pos, int cap, const wchar_t16* src, int src_len)
{
    if (pos < 0 || pos + src_len + 1 > cap)
        return -1;
    for (int i = 0; i < src_len; ++i)
        dst[pos + i] = src[i];
    dst[pos + src_len] = 0;
    return pos + src_len;
}

/* Join `dir` + '\\' + `file` into `out` (cap code units incl. the
 * terminator). Returns the joined length, or -1 on overflow. A
 * `dir` that already ends in a separator does not get a second
 * one — "X:\" + "cmd.exe" must be "X:\cmd.exe", not "X:\\cmd.exe". */
static int pathw_join(wchar_t16* out, int cap, const wchar_t16* dir, int dir_len, const wchar_t16* file, int file_len)
{
    int pos = pathw_append(out, 0, cap, dir, dir_len);
    if (pos < 0)
        return -1;
    if (pos > 0 && !pathw_is_sep(out[pos - 1]))
    {
        if (pos + 2 > cap)
            return -1;
        out[pos++] = '\\';
        out[pos] = 0;
    }
    return pathw_append(out, pos, cap, file, file_len);
}

/* Copy `src` into the caller's buffer per the Win32 path-API
 * convention shared by SearchPathW / GetLongPathNameW /
 * GetVolumePathNameW-style calls: on success return the length
 * WITHOUT the terminator; when the buffer is too small return the
 * length WITH the terminator and write nothing. */
static DWORD pathw_return(const wchar_t16* src, int src_len, wchar_t16* out, DWORD out_cch)
{
    if (out == (wchar_t16*)0 || out_cch < (DWORD)(src_len + 1))
        return (DWORD)(src_len + 1);
    for (int i = 0; i < src_len; ++i)
        out[i] = src[i];
    out[src_len] = 0;
    return (DWORD)src_len;
}

static int pathw_exists(const wchar_t16* path)
{
    return GetFileAttributesW(path) != 0xFFFFFFFFu;
}

/* Try one search directory; on a hit fill `out` and return the
 * Win32 return value, else return 0. `file_part` receives a
 * pointer into `out` at the final component, as Win32 requires. */
static DWORD searchpath_try(const wchar_t16* dir, int dir_len, const wchar_t16* file, int file_len, wchar_t16* out,
                            DWORD out_cch, wchar_t16** file_part)
{
    wchar_t16 candidate[520];
    const int joined =
        pathw_join(candidate, (int)(sizeof(candidate) / sizeof(candidate[0])), dir, dir_len, file, file_len);
    if (joined < 0 || !pathw_exists(candidate))
        return 0;
    const DWORD rv = pathw_return(candidate, joined, out, out_cch);
    if (file_part != (wchar_t16**)0 && out != (wchar_t16*)0 && rv != 0 && rv <= out_cch)
    {
        *file_part = out;
        for (int i = joined - 1; i >= 0; --i)
        {
            if (pathw_is_sep(out[i]))
            {
                *file_part = out + i + 1;
                break;
            }
        }
    }
    return rv;
}

/* SearchPathW — walk the documented search order looking for
 * `file` (+ `ext` when `file` has no extension of its own):
 *   explicit lpPath, else: EXE directory, current directory,
 *   system directory, Windows directory, then each PATH entry.
 *
 * A `file` that is already absolute (drive-qualified or rooted) is
 * probed as-is, matching Win32.
 *
 * The EXE directory is deliberately probed FIRST and the current
 * directory second, which is the safe (SetDllDirectory-hardened)
 * order Windows uses. Reversing it would let a file dropped in the
 * working directory shadow a system binary. */
__declspec(dllexport) DWORD SearchPathW(const wchar_t16* lpPath, const wchar_t16* lpFileName, const wchar_t16* lpExt,
                                        DWORD nBufferLength, wchar_t16* lpBuffer, wchar_t16** lpFilePart)
{
    if (lpFileName == (const wchar_t16*)0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    if (lpFilePart != (wchar_t16**)0)
        *lpFilePart = (wchar_t16*)0;

    /* Compose the name we actually probe: lpExt is only appended
     * when the name carries no extension of its own. */
    wchar_t16 name[280];
    int name_len = pathw_len(lpFileName);
    if (name_len + 1 > (int)(sizeof(name) / sizeof(name[0])))
    {
        SetLastError(206 /* ERROR_FILENAME_EXCED_RANGE */);
        return 0;
    }
    for (int i = 0; i < name_len; ++i)
        name[i] = lpFileName[i];
    name[name_len] = 0;

    int has_ext = 0;
    for (int i = name_len - 1; i >= 0; --i)
    {
        if (pathw_is_sep(name[i]))
            break;
        if (name[i] == '.')
        {
            has_ext = 1;
            break;
        }
    }
    if (!has_ext && lpExt != (const wchar_t16*)0)
    {
        const int ext_len = pathw_len(lpExt);
        const int grown = pathw_append(name, name_len, (int)(sizeof(name) / sizeof(name[0])), lpExt, ext_len);
        if (grown < 0)
        {
            SetLastError(206 /* ERROR_FILENAME_EXCED_RANGE */);
            return 0;
        }
        name_len = grown;
    }

    /* Already absolute — probe it directly, no search. */
    const int rooted = (name_len >= 2 && name[1] == ':') || (name_len >= 1 && pathw_is_sep(name[0]));
    if (rooted)
    {
        if (!pathw_exists(name))
        {
            SetLastError(2 /* ERROR_FILE_NOT_FOUND */);
            return 0;
        }
        const DWORD rv = pathw_return(name, name_len, lpBuffer, nBufferLength);
        if (lpFilePart != (wchar_t16**)0 && lpBuffer != (wchar_t16*)0 && rv != 0 && rv <= nBufferLength)
        {
            *lpFilePart = lpBuffer;
            for (int i = name_len - 1; i >= 0; --i)
            {
                if (pathw_is_sep(lpBuffer[i]))
                {
                    *lpFilePart = lpBuffer + i + 1;
                    break;
                }
            }
        }
        return rv;
    }

    wchar_t16 dir[280];
    DWORD hit;

    if (lpPath != (const wchar_t16*)0)
    {
        /* Caller-supplied path list: semicolon-separated, same as
         * the PATH walk below. */
        int i = 0;
        while (lpPath[i] != 0)
        {
            int d = 0;
            while (lpPath[i] != 0 && lpPath[i] != ';' && d < (int)(sizeof(dir) / sizeof(dir[0])) - 1)
                dir[d++] = lpPath[i++];
            dir[d] = 0;
            while (lpPath[i] != 0 && lpPath[i] != ';')
                ++i; /* skip an over-long element */
            if (lpPath[i] == ';')
                ++i;
            if (d == 0)
                continue;
            hit = searchpath_try(dir, d, name, name_len, lpBuffer, nBufferLength, lpFilePart);
            if (hit != 0)
                return hit;
        }
        SetLastError(2 /* ERROR_FILE_NOT_FOUND */);
        return 0;
    }

    /* 1. Directory of the running EXE. */
    {
        wchar_t16 exe[280];
        const DWORD exe_len = GetModuleFileNameW((HANDLE)0, exe, (DWORD)(sizeof(exe) / sizeof(exe[0])));
        if (exe_len != 0 && exe_len < (DWORD)(sizeof(exe) / sizeof(exe[0])))
        {
            int cut = -1;
            for (int i = (int)exe_len - 1; i >= 0; --i)
            {
                if (pathw_is_sep(exe[i]))
                {
                    cut = i;
                    break;
                }
            }
            if (cut > 0)
            {
                hit = searchpath_try(exe, cut, name, name_len, lpBuffer, nBufferLength, lpFilePart);
                if (hit != 0)
                    return hit;
            }
        }
    }

    /* 2. Current directory. 3. System directory. 4. Windows directory. */
    if (GetCurrentDirectoryW((DWORD)(sizeof(dir) / sizeof(dir[0])), dir) != 0)
    {
        hit = searchpath_try(dir, pathw_len(dir), name, name_len, lpBuffer, nBufferLength, lpFilePart);
        if (hit != 0)
            return hit;
    }
    if (GetSystemDirectoryW(dir, (UINT)(sizeof(dir) / sizeof(dir[0]))) != 0)
    {
        hit = searchpath_try(dir, pathw_len(dir), name, name_len, lpBuffer, nBufferLength, lpFilePart);
        if (hit != 0)
            return hit;
    }
    if (GetWindowsDirectoryW(dir, (UINT)(sizeof(dir) / sizeof(dir[0]))) != 0)
    {
        hit = searchpath_try(dir, pathw_len(dir), name, name_len, lpBuffer, nBufferLength, lpFilePart);
        if (hit != 0)
            return hit;
    }

    /* 5. Each PATH element. */
    {
        wchar_t16 path_env[1024];
        static const wchar_t16 k_path[] = {'P', 'A', 'T', 'H', 0};
        const DWORD got = GetEnvironmentVariableW(k_path, path_env, (DWORD)(sizeof(path_env) / sizeof(path_env[0])));
        if (got != 0 && got < (DWORD)(sizeof(path_env) / sizeof(path_env[0])))
        {
            DWORD i = 0;
            while (i < got)
            {
                int d = 0;
                while (i < got && path_env[i] != ';' && d < (int)(sizeof(dir) / sizeof(dir[0])) - 1)
                    dir[d++] = path_env[i++];
                dir[d] = 0;
                while (i < got && path_env[i] != ';')
                    ++i;
                if (i < got && path_env[i] == ';')
                    ++i;
                if (d == 0)
                    continue;
                hit = searchpath_try(dir, d, name, name_len, lpBuffer, nBufferLength, lpFilePart);
                if (hit != 0)
                    return hit;
            }
        }
    }

    SetLastError(2 /* ERROR_FILE_NOT_FOUND */);
    return 0;
}

/* GetLongPathNameW — expand a path's 8.3 short components.
 *
 * DuetOS never generates 8.3 aliases: the FAT32 layer reads and
 * writes long names directly and no other backend has a short-name
 * namespace at all. The long form of any DuetOS path is therefore
 * the path itself, so the correct implementation is "verify the
 * path exists, then hand it back". That is a real answer, not a
 * placeholder — it is what the contract asks for on a filesystem
 * with no alias table. */
// GAP (DEFERRED): expanding a genuine short name (e.g. PROGRA~1) needs a
// per-volume 8.3 alias table, and no DuetOS filesystem driver or syscall
// exposes one; guessing "~N" from enumeration order would return the wrong
// file. Such a name therefore round-trips unchanged when it exists.
__declspec(dllexport) DWORD GetLongPathNameW(const wchar_t16* lpszShortPath, wchar_t16* lpszLongPath, DWORD cchBuffer)
{
    if (lpszShortPath == (const wchar_t16*)0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    if (!pathw_exists(lpszShortPath))
    {
        SetLastError(2 /* ERROR_FILE_NOT_FOUND */);
        return 0;
    }
    return pathw_return(lpszShortPath, pathw_len(lpszShortPath), lpszLongPath, cchBuffer);
}

__declspec(dllexport) DWORD GetShortPathNameW(const wchar_t16* lpszLongPath, wchar_t16* lpszShortPath, DWORD cchBuffer)
{
    return GetLongPathNameW(lpszLongPath, lpszShortPath, cchBuffer);
}

__declspec(dllexport) HANDLE FindFirstChangeNotificationW(const wchar_t16* lpPathName, BOOL bWatchSubtree,
                                                          DWORD dwNotifyFilter)
{
    (void)lpPathName;
    (void)bWatchSubtree;
    (void)dwNotifyFilter;
    SetLastError(120 /* ERROR_CALL_NOT_IMPLEMENTED */);
    return (HANDLE)(UINT_PTR)(-1LL); /* INVALID_HANDLE_VALUE */
}

__declspec(dllexport) BOOL FindNextChangeNotification(HANDLE hChangeHandle)
{
    (void)hChangeHandle;
    return 0;
}

__declspec(dllexport) BOOL FindCloseChangeNotification(HANDLE hChangeHandle)
{
    (void)hChangeHandle;
    return 1;
}

__declspec(dllexport) DWORD QueryDosDeviceW(const wchar_t16* lpDeviceName, wchar_t16* lpTargetPath, DWORD ucchMax)
{
    if (lpTargetPath == (wchar_t16*)0 || ucchMax < 4)
    {
        SetLastError(122);
        return 0;
    }
    if (lpDeviceName == (const wchar_t16*)0)
    {
        /* Return "C:\0\0" */
        lpTargetPath[0] = 'C';
        lpTargetPath[1] = ':';
        lpTargetPath[2] = 0;
        lpTargetPath[3] = 0;
        return 4;
    }
    static const wchar_t16 k_vol[] = {'\\', 'D', 'e', 'v', 'i', 'c', 'e', '\\', 'H', 'a', 'r', 'd',
                                      'd',  'i', 's', 'k', 'V', 'o', 'l', 'u',  'm', 'e', '1', 0};
    DWORD need = (DWORD)(sizeof(k_vol) / sizeof(k_vol[0]));
    if (ucchMax < need + 1)
    {
        SetLastError(122);
        return 0;
    }
    for (DWORD i = 0; i < need; ++i)
        lpTargetPath[i] = k_vol[i];
    lpTargetPath[need] = 0;
    return need + 1;
}

/* GetVolumePathNameW — the mount point that owns `lpszFileName`.
 *
 * DuetOS mounts every volume at a drive letter and has no volume
 * mounted into a directory, so the owning mount point of any path
 * is its drive root. A rooted path with no drive letter belongs to
 * the current drive. */
// GAP (DEFERRED): the VFS has no directory-mounted (junction-style)
// volumes and no syscall to enumerate mount points, so there is nothing to
// probe on each ancestor; the drive root is the only possible answer until
// nested mounts exist.
__declspec(dllexport) BOOL GetVolumePathNameW(const wchar_t16* lpszFileName, wchar_t16* lpszVolumePathName,
                                              DWORD cchBufferLength)
{
    if (lpszFileName == (const wchar_t16*)0 || lpszVolumePathName == (wchar_t16*)0 || cchBufferLength < 4)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }

    wchar_t16 drive;
    if (lpszFileName[0] != 0 && lpszFileName[1] == ':')
    {
        drive = lpszFileName[0];
    }
    else
    {
        wchar_t16 cwd[280];
        if (GetCurrentDirectoryW((DWORD)(sizeof(cwd) / sizeof(cwd[0])), cwd) == 0 || cwd[0] == 0 || cwd[1] != ':')
        {
            SetLastError(3 /* ERROR_PATH_NOT_FOUND */);
            return 0;
        }
        drive = cwd[0];
    }

    lpszVolumePathName[0] = drive;
    lpszVolumePathName[1] = ':';
    lpszVolumePathName[2] = '\\';
    lpszVolumePathName[3] = 0;
    return 1;
}

/* ------------------------------------------------------------------
 * GetFileInformationByHandleEx / SetFileInformationByHandle
 * ------------------------------------------------------------------ */

/* Owned by kernel32_io.c. */
__declspec(dllexport) BOOL GetFileSizeEx(HANDLE h, long long* lpFileSize);
__declspec(dllexport) BOOL GetFileTime(HANDLE f, void* create, void* access, void* write);
__declspec(dllexport) BOOL GetFileInformationByHandle(HANDLE f, void* info);
__declspec(dllexport) DWORD GetFinalPathNameByHandleW(HANDLE h, wchar_t16* lpszFilePath, DWORD cchFilePath,
                                                      DWORD dwFlags);
__declspec(dllexport) BOOL SetFileTime(HANDLE hFile, const void* lpCreationTime, const void* lpLastAccessTime,
                                       const void* lpLastWriteTime);

/* FILE_INFO_BY_HANDLE_CLASS values we answer. */
#define DUETOS_FileBasicInfo 0
#define DUETOS_FileStandardInfo 1
#define DUETOS_FileNameInfo 2
#define DUETOS_FileDispositionInfo 4
#define DUETOS_FileAllocationInfo 5
#define DUETOS_FileEndOfFileInfo 6
#define DUETOS_FileStreamInfo 7
#define DUETOS_FileCompressionInfo 8
#define DUETOS_FileAttributeTagInfo 9
#define DUETOS_FileStorageInfo 16
#define DUETOS_FileAlignmentInfo 17
#define DUETOS_FileIdInfo 18
#define DUETOS_FileDispositionInfoEx 21

/* GetFileInformationByHandleEx — standard Win32 info classes backed by
 * DuetOS handle metadata: FileBasicInfo, FileStandardInfo, FileNameInfo,
 * FileStreamInfo, FileCompressionInfo, FileAttributeTagInfo,
 * FileStorageInfo, FileAlignmentInfo, and FileIdInfo. Remaining
 * directory/remote classes fail with ERROR_INVALID_PARAMETER. */
__declspec(dllexport) BOOL GetFileInformationByHandleEx(HANDLE hFile, int FileInformationClass, void* lpFileInformation,
                                                        DWORD dwBufferSize)
{
    if (lpFileInformation == (void*)0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }

    if (FileInformationClass == DUETOS_FileBasicInfo)
    {
        /* FILE_BASIC_INFO: 4 * LARGE_INTEGER + DWORD FileAttributes
         * (+ 4 bytes tail padding) = 40 bytes. */
        if (dwBufferSize < 40)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        unsigned char* b = (unsigned char*)lpFileInformation;
        for (DWORD i = 0; i < 40; ++i)
            b[i] = 0;
        long long created = 0, accessed = 0, written = 0;
        if (!GetFileTime(hFile, &created, &accessed, &written))
            return 0;
        *(long long*)(b + 0) = created;
        *(long long*)(b + 8) = accessed;
        *(long long*)(b + 16) = written;
        *(long long*)(b + 24) = written; /* ChangeTime */
        *(DWORD*)(b + 32) = 0x80;        /* FILE_ATTRIBUTE_NORMAL */
        return 1;
    }

    if (FileInformationClass == DUETOS_FileStandardInfo)
    {
        /* FILE_STANDARD_INFO: AllocationSize + EndOfFile (LARGE_INTEGER),
         * NumberOfLinks (DWORD), DeletePending + Directory (BOOLEAN),
         * padded to 24 bytes. */
        if (dwBufferSize < 24)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        long long size = 0;
        if (!GetFileSizeEx(hFile, &size))
            return 0;
        unsigned char* b = (unsigned char*)lpFileInformation;
        for (DWORD i = 0; i < 24; ++i)
            b[i] = 0;
        *(long long*)(b + 0) = size; /* AllocationSize */
        *(long long*)(b + 8) = size; /* EndOfFile */
        *(DWORD*)(b + 16) = 1;       /* NumberOfLinks */
        b[20] = 0;                   /* DeletePending */
        b[21] = 0;                   /* Directory */
        return 1;
    }

    if (FileInformationClass == DUETOS_FileNameInfo)
    {
        /* FILE_NAME_INFO: DWORD FileNameLength (in bytes) + WCHAR FileName[1]. */
        if (dwBufferSize < 8)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        wchar_t16 path[260];
        const DWORD chars = GetFinalPathNameByHandleW(hFile, path, 260u, 0u);
        if (chars == 0u || chars >= 260u)
            return 0;
        /* Strip leading "\\?\" prefix if present to match Win32 FileNameInfo. */
        const wchar_t16* src = path;
        DWORD src_chars = chars;
        if (src_chars >= 6u && src[0] == '\\' && src[1] == '\\' && src[2] == '?' && src[3] == '\\' && src[5] == ':')
        {
            src += 6u;
            src_chars -= 6u;
        }
        const DWORD name_bytes = src_chars * 2u;
        unsigned char* b = (unsigned char*)lpFileInformation;
        *(DWORD*)(b + 0) = name_bytes;
        if (dwBufferSize < 4u + name_bytes)
        {
            SetLastError(234 /* ERROR_MORE_DATA */);
            return 0;
        }
        wchar_t16* dst = (wchar_t16*)(b + 4);
        for (DWORD i = 0; i < src_chars; ++i)
            dst[i] = src[i];
        if (dwBufferSize >= 4u + name_bytes + 2u)
            dst[src_chars] = 0;
        return 1;
    }

    if (FileInformationClass == DUETOS_FileStreamInfo)
    {
        /* FILE_STREAM_INFO: NextEntryOffset(4) + StreamNameLength(4) +
         * StreamSize(8) + StreamAllocationSize(8) + StreamName(WCHAR[7] "::$DATA") = 38 bytes (40 aligned). */
        static const wchar_t16 kDefaultStream[] = {':', ':', '$', 'D', 'A', 'T', 'A', 0};
        const DWORD name_chars = 7u;
        const DWORD needed = 24u + name_chars * 2u;
        if (dwBufferSize < needed)
        {
            SetLastError(234 /* ERROR_MORE_DATA */);
            return 0;
        }
        long long size = 0;
        if (!GetFileSizeEx(hFile, &size))
            return 0;
        unsigned char* b = (unsigned char*)lpFileInformation;
        for (DWORD i = 0; i < needed; ++i)
            b[i] = 0;
        *(DWORD*)(b + 0) = 0u;              /* NextEntryOffset = 0 (last entry) */
        *(DWORD*)(b + 4) = name_chars * 2u; /* StreamNameLength in bytes */
        *(long long*)(b + 8) = size;        /* StreamSize */
        *(long long*)(b + 16) = size;       /* StreamAllocationSize */
        wchar_t16* dst = (wchar_t16*)(b + 24);
        for (DWORD i = 0; i < name_chars; ++i)
            dst[i] = kDefaultStream[i];
        return 1;
    }

    if (FileInformationClass == DUETOS_FileCompressionInfo)
    {
        /* FILE_COMPRESSION_INFO: LARGE_INTEGER CompressedFileSize +
         * WORD CompressionFormat + 3x BYTE shift + 3x BYTE reserved = 16 bytes. */
        if (dwBufferSize < 16)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        long long size = 0;
        if (!GetFileSizeEx(hFile, &size))
            return 0;
        unsigned char* b = (unsigned char*)lpFileInformation;
        for (DWORD i = 0; i < 16; ++i)
            b[i] = 0;
        *(long long*)(b + 0) = size; /* CompressedFileSize */
        /* CompressionFormat = 0 (COMPRESSION_FORMAT_NONE) */
        return 1;
    }

    if (FileInformationClass == DUETOS_FileAttributeTagInfo)
    {
        /* FILE_ATTRIBUTE_TAG_INFO: DWORD FileAttributes + DWORD ReparseTag = 8 bytes. */
        if (dwBufferSize < 8)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        long long size = 0;
        if (!GetFileSizeEx(hFile, &size))
        {
            SetLastError(6 /* ERROR_INVALID_HANDLE */);
            return 0;
        }
        unsigned char* b = (unsigned char*)lpFileInformation;
        *(DWORD*)(b + 0) = 0x80u; /* FILE_ATTRIBUTE_NORMAL */
        *(DWORD*)(b + 4) = 0u;    /* ReparseTag (no reparse points) */
        return 1;
    }

    if (FileInformationClass == DUETOS_FileStorageInfo)
    {
        /* FILE_STORAGE_INFO: 7 * ULONG = 28 bytes. */
        if (dwBufferSize < 28)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        long long size = 0;
        if (!GetFileSizeEx(hFile, &size))
        {
            SetLastError(6 /* ERROR_INVALID_HANDLE */);
            return 0;
        }
        DWORD* d = (DWORD*)lpFileInformation;
        d[0] = 512u;  /* LogicalBytesPerSector */
        d[1] = 4096u; /* PhysicalBytesPerSectorForAtomicity */
        d[2] = 4096u; /* PhysicalBytesPerSectorForPerformance */
        d[3] = 4096u; /* FileSystemEffectivePhysicalBytesPerSectorForAtomicity */
        d[4] = 0u;    /* Flags */
        d[5] = 0u;    /* ByteOffsetForSectorAlignment */
        d[6] = 0u;    /* ByteOffsetForPartitionAlignment */
        return 1;
    }

    if (FileInformationClass == DUETOS_FileAlignmentInfo)
    {
        /* FILE_ALIGNMENT_INFO: ULONG AlignmentRequirement = 4 bytes. */
        if (dwBufferSize < 4)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        long long size = 0;
        if (!GetFileSizeEx(hFile, &size))
        {
            SetLastError(6 /* ERROR_INVALID_HANDLE */);
            return 0;
        }
        *(DWORD*)lpFileInformation = 0u; /* FILE_BYTE_ALIGNMENT */
        return 1;
    }

    if (FileInformationClass == DUETOS_FileIdInfo)
    {
        /* FILE_ID_INFO: ULONGLONG VolumeSerialNumber + FILE_ID_128 FileId = 24 bytes. */
        if (dwBufferSize < 24)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        unsigned char bhfi[52];
        if (!GetFileInformationByHandle(hFile, bhfi))
            return 0;
        unsigned char* b = (unsigned char*)lpFileInformation;
        for (DWORD i = 0; i < 24; ++i)
            b[i] = 0;
        *(unsigned long long*)(b + 0) = (unsigned long long)(*(DWORD*)(bhfi + 28)); /* VolumeSerialNumber */
        *(DWORD*)(b + 8) = *(DWORD*)(bhfi + 48);                                    /* nFileIndexLow */
        *(DWORD*)(b + 12) = *(DWORD*)(bhfi + 44);                                   /* nFileIndexHigh */
        return 1;
    }

    SetLastError(87 /* ERROR_INVALID_PARAMETER */);
    return 0;
}

__declspec(dllexport) BOOL SetFileInformationByHandle(HANDLE hFile, int FileInformationClass, void* lpFileInformation,
                                                      DWORD dwBufferSize)
{
    if (FileInformationClass == DUETOS_FileBasicInfo)
    {
        /* FILE_BASIC_INFO: 40 bytes (CreationTime, LastAccessTime, LastWriteTime,
         * ChangeTime, FileAttributes). Forward timestamps to SetFileTime. */
        if (lpFileInformation == (void*)0 || dwBufferSize < 40)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        if (!kernel32_is_file_handle_raw((unsigned long long)(UINT_PTR)hFile))
        {
            SetLastError(6 /* ERROR_INVALID_HANDLE */);
            return 0;
        }
        const unsigned char* b = (const unsigned char*)lpFileInformation;
        return SetFileTime(hFile, b + 0, b + 8, b + 16);
    }

    if (FileInformationClass == DUETOS_FileDispositionInfo || FileInformationClass == DUETOS_FileDispositionInfoEx)
    {
        const DWORD min_sz = (FileInformationClass == DUETOS_FileDispositionInfo) ? 1u : 4u;
        if (lpFileInformation == (void*)0 || dwBufferSize < min_sz)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        if (!kernel32_is_file_handle_raw((unsigned long long)(UINT_PTR)hFile))
        {
            SetLastError(6 /* ERROR_INVALID_HANDLE */);
            return 0;
        }
        const DWORD flags = (FileInformationClass == DUETOS_FileDispositionInfo)
                                ? (DWORD)(*(const unsigned char*)lpFileInformation)
                                : (*(const DWORD*)lpFileInformation);
        if ((flags & 1u) == 0u)
            return 1; /* clearing delete-on-close is a valid no-op */
        SetLastError(50 /* ERROR_NOT_SUPPORTED */);
        return 0;
    }

    if (FileInformationClass == DUETOS_FileAllocationInfo || FileInformationClass == DUETOS_FileEndOfFileInfo)
    {
        /* FILE_ALLOCATION_INFO / FILE_END_OF_FILE_INFO: single 8-byte
         * signed LARGE_INTEGER length. */
        if (lpFileInformation == (void*)0 || dwBufferSize < 8)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        const unsigned char* p = (const unsigned char*)lpFileInformation;
        unsigned long long uval = 0;
        for (int i = 0; i < 8; ++i)
            uval |= ((unsigned long long)p[i]) << (i * 8);
        long long target_size = (long long)uval;
        if (target_size < 0)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        if (!kernel32_is_file_handle_raw((unsigned long long)(UINT_PTR)hFile))
        {
            SetLastError(6 /* ERROR_INVALID_HANDLE */);
            return 0;
        }
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)232), /* SYS_FILE_TRUNCATE */
                           "D"((long long)(UINT_PTR)hFile), "S"(target_size)
                         : "memory");
        if (rv != 0)
        {
            SetLastError(5 /* ERROR_ACCESS_DENIED */);
            return 0;
        }
        return 1;
    }

    /* Distinguish "I know this class and cannot do it" from "I do not
     * know this class at all" so a caller's diagnostics stay useful. */
    if (FileInformationClass >= 0 && FileInformationClass <= 22)
        SetLastError(50 /* ERROR_NOT_SUPPORTED */);
    else
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
    return 0;
}

__declspec(dllexport) DWORD GetTempPath2A(DWORD cb, char* out)
{
    return GetTempPathA(cb, out);
}

__declspec(dllexport) DWORD GetTempPath2W(DWORD cb, wchar_t16* out)
{
    return GetTempPathW(cb, out);
}

__declspec(dllexport) BOOL IsDBCSLeadByteEx(unsigned int CodePage, unsigned char TestChar)
{
    (void)CodePage;
    (void)TestChar;
    return 0;
}

__declspec(dllexport) void SetFileApisToOEM(void) {}

__declspec(dllexport) void SetFileApisToANSI(void) {}

__declspec(dllexport) BOOL FileTimeToDosDateTime(const void* lpFileTime, unsigned short* lpFatDate,
                                                 unsigned short* lpFatTime)
{
    (void)lpFileTime;
    /* 2024-01-01 00:00:00 in DOS FAT date/time format */
    if (lpFatDate != (unsigned short*)0)
        *lpFatDate = (unsigned short)(((2024u - 1980u) << 9) | (1u << 5) | 1u);
    if (lpFatTime != (unsigned short*)0)
        *lpFatTime = 0u;
    return 1;
}

__declspec(dllexport) BOOL DosDateTimeToFileTime(unsigned short wFatDate, unsigned short wFatTime, void* lpFileTime)
{
    (void)wFatDate;
    (void)wFatTime;
    if (lpFileTime != (void*)0)
    {
        unsigned long long* ft = (unsigned long long*)lpFileTime;
        *ft = 0x01DA43B5DC9E0000ULL;
    }
    return 1;
}

__declspec(dllexport) BOOL CreateHardLinkW(const wchar_t16* lpFileName, const wchar_t16* lpExistingFileName, void* sa)
{
    (void)lpFileName;
    (void)lpExistingFileName;
    (void)sa;
    SetLastError(50 /* ERROR_NOT_SUPPORTED */);
    return 0;
}

__declspec(dllexport) BOOL MoveFileWithProgressW(const wchar_t16* lpExistingFileName, const wchar_t16* lpNewFileName,
                                                 void* lpProgressRoutine, void* lpData, DWORD dwFlags)
{
    (void)lpProgressRoutine;
    (void)lpData;
    (void)dwFlags;
    return MoveFileW(lpExistingFileName, lpNewFileName);
}

__declspec(dllexport) HANDLE FindFirstStreamW(const wchar_t16* lpFileName, int InfoLevel, void* lpFindStreamData,
                                              DWORD dwFlags)
{
    (void)lpFileName;
    (void)InfoLevel;
    (void)lpFindStreamData;
    (void)dwFlags;
    SetLastError(120 /* ERROR_CALL_NOT_IMPLEMENTED */);
    return (HANDLE)(long long)-1;
}

__declspec(dllexport) BOOL FindNextStreamW(HANDLE hFindStream, void* lpFindStreamData)
{
    (void)hFindStream;
    (void)lpFindStreamData;
    SetLastError(38 /* ERROR_HANDLE_EOF */);
    return 0;
}

__declspec(dllexport) BOOL SetDllDirectoryW(const wchar_t16* lpPathName)
{
    (void)lpPathName;
    return 1;
}

__declspec(dllexport) BOOL NeedCurrentDirectoryForExePathW(const wchar_t16* ExeName)
{
    (void)ExeName;
    return 1;
}

__declspec(dllexport) BOOL SetNamedPipeHandleState(HANDLE hNamedPipe, DWORD* lpMode, DWORD* lpMaxCollectionCount,
                                                   DWORD* lpCollectDataTimeout)
{
    (void)hNamedPipe;
    (void)lpMode;
    (void)lpMaxCollectionCount;
    (void)lpCollectDataTimeout;
    return 1;
}

__declspec(dllexport) BOOL GetNamedPipeHandleStateW(HANDLE hNamedPipe, DWORD* lpState, DWORD* lpCurInstances,
                                                    DWORD* lpMaxCollectionCount, DWORD* lpCollectDataTimeout,
                                                    wchar_t16* lpUserName, DWORD nMaxUserNameSize)
{
    (void)hNamedPipe;
    if (lpState != (DWORD*)0)
        *lpState = 0u;
    if (lpCurInstances != (DWORD*)0)
        *lpCurInstances = 1u;
    if (lpMaxCollectionCount != (DWORD*)0)
        *lpMaxCollectionCount = 0u;
    if (lpCollectDataTimeout != (DWORD*)0)
        *lpCollectDataTimeout = 0u;
    if (lpUserName != (wchar_t16*)0 && nMaxUserNameSize > 0u)
        lpUserName[0] = 0;
    return 1;
}

__declspec(dllexport) long CopyFile2(const wchar_t16* pwszExistingFileName, const wchar_t16* pwszNewFileName,
                                     void* pExtendedParameters)
{
    (void)pExtendedParameters;
    return CopyFileW(pwszExistingFileName, pwszNewFileName, 0) ? 0L : (long)0x80004005UL;
}

__declspec(dllexport) unsigned char CreateSymbolicLinkW(const wchar_t16* lpSymlinkFileName,
                                                        const wchar_t16* lpTargetFileName, DWORD dwFlags)
{
    (void)lpSymlinkFileName;
    (void)lpTargetFileName;
    (void)dwFlags;
    SetLastError(1314u /* ERROR_PRIVILEGE_NOT_HELD */);
    return 0;
}

__declspec(dllexport) BOOL GetVolumePathNamesForVolumeNameW(const wchar_t16* lpszVolumeName, wchar_t16* lpszVolumePath,
                                                            DWORD cchBufferLength, DWORD* lpcchReturnLength)
{
    (void)lpszVolumeName;
    if (lpcchReturnLength != (DWORD*)0)
        *lpcchReturnLength = 5u;
    if (lpszVolumePath == (wchar_t16*)0 || cchBufferLength < 5u)
    {
        SetLastError(234u /* ERROR_MORE_DATA */);
        return 0;
    }
    lpszVolumePath[0] = 'C';
    lpszVolumePath[1] = ':';
    lpszVolumePath[2] = '\\';
    lpszVolumePath[3] = 0;
    lpszVolumePath[4] = 0;
    return 1;
}

__declspec(dllexport) BOOL AllocConsole(void)
{
    return 1;
}

__declspec(dllexport) BOOL FreeConsole(void)
{
    return 1;
}

/* --- PathCch* helpers (api-ms-win-core-path-l1-1-0) --- */

__declspec(dllexport) long PathCchSkipRoot(const wchar_t16* pszPath, const wchar_t16** ppszRootEnd)
{
    if (!pszPath || !ppszRootEnd)
        return (long)0x80070057UL; /* E_INVALIDARG */
    if (((pszPath[0] >= 'A' && pszPath[0] <= 'Z') || (pszPath[0] >= 'a' && pszPath[0] <= 'z')) && pszPath[1] == ':')
    {
        *ppszRootEnd = (pszPath[2] == '\\' || pszPath[2] == '/') ? (pszPath + 3) : (pszPath + 2);
        return 0L; /* S_OK */
    }
    if (pszPath[0] == '\\' || pszPath[0] == '/')
    {
        if (pszPath[1] == '\\' || pszPath[1] == '/')
        {
            const wchar_t16* p = pszPath + 2;
            while (*p && *p != '\\' && *p != '/')
                ++p;
            if (*p)
                ++p;
            while (*p && *p != '\\' && *p != '/')
                ++p;
            if (*p)
                ++p;
            *ppszRootEnd = p;
            return 0L;
        }
        *ppszRootEnd = pszPath + 1;
        return 0L;
    }
    *ppszRootEnd = pszPath;
    return (long)0x80070057UL;
}

__declspec(dllexport) long PathCchCombineEx(wchar_t16* pszPathOut, unsigned long long cchPathOut,
                                            const wchar_t16* pszPathIn, const wchar_t16* pszMore, unsigned long dwFlags)
{
    (void)dwFlags;
    if (!pszPathOut || cchPathOut == 0)
        return (long)0x80070057UL;
    pszPathOut[0] = 0;
    const int more_abs =
        pszMore &&
        (((pszMore[0] >= 'A' && pszMore[0] <= 'Z') || (pszMore[0] >= 'a' && pszMore[0] <= 'z')) && pszMore[1] == ':');
    unsigned long long pos = 0;
    if (!more_abs && pszPathIn && pszPathIn[0])
    {
        while (pszPathIn[pos] && pos + 1 < cchPathOut)
        {
            pszPathOut[pos] = pszPathIn[pos];
            ++pos;
        }
        if (pszPathIn[pos])
            return (long)0x8007007AUL; /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
    }
    if (pszMore && pszMore[0])
    {
        const wchar_t16* src = pszMore;
        if (pos > 0 && pszPathOut[pos - 1] != '\\' && pszPathOut[pos - 1] != '/' && src[0] != '\\' && src[0] != '/')
        {
            if (pos + 1 >= cchPathOut)
                return (long)0x8007007AUL;
            pszPathOut[pos++] = '\\';
        }
        else if (pos > 0 && (pszPathOut[pos - 1] == '\\' || pszPathOut[pos - 1] == '/') &&
                 (src[0] == '\\' || src[0] == '/'))
        {
            ++src;
        }
        while (*src && pos + 1 < cchPathOut)
            pszPathOut[pos++] = *src++;
        if (*src)
            return (long)0x8007007AUL;
    }
    pszPathOut[pos] = 0;
    return 0L;
}

/* --- Wave 5 engine FS / pipe / mapping / locale exports --- */

extern __declspec(dllexport) HANDLE CreateFileMappingW(HANDLE hFile, void* sec, DWORD protect, DWORD sizeHigh,
                                                       DWORD sizeLow, const WCHAR_t* name);
extern __declspec(dllexport) HANDLE OpenFileMappingW(DWORD desired, BOOL inherit, const WCHAR_t* name);
extern __declspec(dllexport) int GetLocaleInfoW(unsigned long lcid, unsigned long lctype, wchar_t16* buf, int cchData);

__declspec(dllexport) BOOL MoveFileExW(const wchar_t16* lpExistingFileName, const wchar_t16* lpNewFileName,
                                       DWORD dwFlags)
{
    (void)dwFlags;
    return MoveFileW(lpExistingFileName, lpNewFileName);
}

__declspec(dllexport) BOOL MoveFileExA(const char* lpExistingFileName, const char* lpNewFileName, DWORD dwFlags)
{
    (void)dwFlags;
    return MoveFileA(lpExistingFileName, lpNewFileName);
}

__declspec(dllexport) BOOL CreateDirectoryExW(const wchar_t16* lpTemplateDirectory, const wchar_t16* lpNewDirectory,
                                              void* lpSecurityAttributes)
{
    (void)lpTemplateDirectory;
    return CreateDirectoryW(lpNewDirectory, lpSecurityAttributes);
}

__declspec(dllexport) BOOL PeekNamedPipe(HANDLE hNamedPipe, void* lpBuffer, DWORD nBufferSize, DWORD* lpBytesRead,
                                         DWORD* lpTotalBytesAvail, DWORD* lpBytesLeftThisMessage)
{
    unsigned int state[4] = {0u, 0u, 0u, 0u};
    if (kernel32_pipe_state(hNamedPipe, lpBuffer, nBufferSize, state) != 0 || state[0] != 3u)
    {
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    if ((state[1] & 1u) != 0u)
    {
        SetLastError(5 /* ERROR_ACCESS_DENIED: the write end */);
        return 0;
    }
    if (state[2] == 0u && (state[1] & 2u) != 0u)
    {
        SetLastError(109 /* ERROR_BROKEN_PIPE */);
        return 0;
    }
    if (lpBytesRead != (DWORD*)0)
        *lpBytesRead = state[3];
    if (lpTotalBytesAvail != (DWORD*)0)
        *lpTotalBytesAvail = state[2];
    if (lpBytesLeftThisMessage != (DWORD*)0)
        *lpBytesLeftThisMessage = 0u; /* byte pipes have no messages */
    return 1;
}

__declspec(dllexport) BOOL AreFileApisANSI(void)
{
    return 1;
}

__declspec(dllexport) BOOL IsDBCSLeadByte(unsigned char TestChar)
{
    (void)TestChar;
    return 0;
}

int kernel32_file_times_op(unsigned long long op, HANDLE f, unsigned long long times[3]);

/* SetFileTime - store the supplied FILETIMEs in the kernel per-file
 * timestamp overlay (SYS_WIN32_EXT_OP op 3, kCapFsWrite). A NULL
 * pointer travels as 0 = "leave unchanged"; so does an all-ones
 * FILETIME (Win32's "stop updating" sentinel -- the kernel performs no
 * automatic updates to stop). Every later GetFileTime / FileBasicInfo
 * query on the same file, from any process, observes the values. */
__declspec(dllexport) BOOL SetFileTime(HANDLE hFile, const void* lpCreationTime, const void* lpLastAccessTime,
                                       const void* lpLastWriteTime)
{
    if (!kernel32_is_file_handle_raw((unsigned long long)hFile))
    {
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    const void* ins[3] = {lpCreationTime, lpLastAccessTime, lpLastWriteTime};
    unsigned long long t[3] = {0, 0, 0};
    for (int i = 0; i < 3; ++i)
    {
        if (ins[i] != (const void*)0)
        {
            const unsigned char* p = (const unsigned char*)ins[i];
            for (int k = 0; k < 8; ++k)
                t[i] |= ((unsigned long long)p[k]) << (k * 8);
        }
    }
    if (!kernel32_file_times_op(3 /* FileSetTimes */, hFile, t))
    {
        SetLastError(5 /* ERROR_ACCESS_DENIED */);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL CancelIo(HANDLE hFile)
{
    (void)hFile;
    return 1;
}

__declspec(dllexport) BOOL DeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode, void* lpInBuffer, DWORD nInBufferSize,
                                           void* lpOutBuffer, DWORD nOutBufferSize, DWORD* lpBytesReturned,
                                           void* lpOverlapped)
{
    (void)hDevice;
    (void)dwIoControlCode;
    (void)lpInBuffer;
    (void)nInBufferSize;
    (void)lpOutBuffer;
    (void)nOutBufferSize;
    (void)lpOverlapped;
    if (lpBytesReturned != (DWORD*)0)
        *lpBytesReturned = 0u;
    SetLastError(1u /* ERROR_INVALID_FUNCTION */);
    return 0;
}

__declspec(dllexport) HANDLE CreateFileMappingA(HANDLE hFile, void* sec, DWORD protect, DWORD sizeHigh, DWORD sizeLow,
                                                const char* name)
{
    if (!name)
        return CreateFileMappingW(hFile, sec, protect, sizeHigh, sizeLow, (const WCHAR_t*)0);
    WCHAR_t w[260];
    int i = 0;
    while (name[i] && i < 259)
    {
        w[i] = (WCHAR_t)(unsigned char)name[i];
        ++i;
    }
    w[i] = 0;
    return CreateFileMappingW(hFile, sec, protect, sizeHigh, sizeLow, w);
}

__declspec(dllexport) HANDLE OpenFileMappingA(DWORD desired, BOOL inherit, const char* name)
{
    if (!name)
        return OpenFileMappingW(desired, inherit, (const WCHAR_t*)0);
    WCHAR_t w[260];
    int i = 0;
    while (name[i] && i < 259)
    {
        w[i] = (WCHAR_t)(unsigned char)name[i];
        ++i;
    }
    w[i] = 0;
    return OpenFileMappingW(desired, inherit, w);
}

__declspec(dllexport) BOOL GetComputerNameW(wchar_t16* lpBuffer, DWORD* nSize)
{
    static const wchar_t16 kName[] = {'D', 'U', 'E', 'T', 'O', 'S', 0};
    if (!nSize)
        return 0;
    if (!lpBuffer || *nSize < 7u)
    {
        *nSize = 7u;
        SetLastError(111u /* ERROR_BUFFER_OVERFLOW */);
        return 0;
    }
    for (DWORD i = 0; i < 7u; ++i)
        lpBuffer[i] = kName[i];
    *nSize = 6u;
    return 1;
}

__declspec(dllexport) int GetLocaleInfoA(unsigned long lcid, unsigned long lctype, char* lpLCData, int cchData)
{
    wchar_t16 wbuf[128];
    int n = GetLocaleInfoW(lcid, lctype, wbuf, 128);
    if (n <= 0)
        return 0;
    if (!lpLCData || cchData == 0)
        return n;
    if (cchData < n)
    {
        SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
        return 0;
    }
    for (int i = 0; i < n; ++i)
        lpLCData[i] = (wbuf[i] < 0x80u) ? (char)wbuf[i] : '?';
    return n;
}

__declspec(dllexport) BOOL EnumSystemLocalesW(void* lpLocaleEnumProc, DWORD dwFlags)
{
    (void)lpLocaleEnumProc;
    (void)dwFlags;
    return 1;
}

__declspec(dllexport) void* AddDllDirectory(const wchar_t16* NewDirectory)
{
    (void)NewDirectory;
    return (void*)0xD11D0001ULL;
}
#endif /* !DUETOS_VERIFY_VERSION_IMPL_ONLY */
#endif /* !DUETOS_WAVE25_HOST_TEST */
