#pragma once

#include "util/compiler.h"
#include "util/types.h"

/*
 * DuetOS Trash: original-path record codec (pure; hosted-testable).
 *
 * TrashMove records where an item came from in TRASH/META/<8 hex>.ORG, the
 * hex being FNV-1a 32 of the upper-cased trash leaf (8.3, no LFN emission
 * needed). TrashRestore reads it back so a file trashed from SUB/ returns
 * to SUB/. META is a subdirectory: TrashList / the Files trash view never
 * list it; TrashEmpty drops each item's record but keeps the directory.
 *
 * Record body: "DTO1\n<leaf>\n<volume-relative path>\n".
 * DecodeRecord fails closed (the caller then restores into the volume
 * root): wrong magic, a leaf that is not the entry being restored, a path
 * whose last component is not that leaf, an empty / "." / ".." component,
 * a backslash or non-printable byte, trailing bytes, or a path that does
 * not fit `out_cap`. Leaves compare ASCII case-insensitively (FAT names).
 */

namespace duetos::apps::trash::origin
{

inline constexpr char kMetaDir[] = "TRASH/META";
inline constexpr u32 kPathCap = 160; // == trash.cpp kPathCap
inline constexpr u32 kRecordCap = 5 + 2 * kPathCap + 2;
inline constexpr u32 kSidecarPathCap = sizeof(kMetaDir) + 1 + 8 + 4; // dir '/' hex ".ORG" NUL

inline constexpr char UpperAscii(char c)
{
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c;
}

// a[0..alen) equals the NUL-terminated b, ASCII case-insensitive.
inline bool EqCiN(const char* a, u32 alen, const char* b)
{
    u32 i = 0;
    for (; i < alen; ++i)
    {
        if (b[i] == '\0' || UpperAscii(a[i]) != UpperAscii(b[i]))
            return false;
    }
    return b[i] == '\0';
}

// Index of the first byte of the last '/'-separated component of p[0..len).
inline u32 LeafStart(const char* p, u32 len)
{
    u32 s = len;
    while (s > 0 && p[s - 1] != '/')
        --s;
    return s;
}

// p[0..len): optional leading '/', then '/'-separated components; each one
// non-empty, not "." / "..", printable ASCII without '\\'.
inline bool PathIsSafe(const char* p, u32 len)
{
    u32 i = (len > 0 && p[0] == '/') ? 1u : 0u;
    if (i >= len)
        return false;
    u32 comp = i;
    for (; i <= len; ++i)
    {
        if (i < len && p[i] != '/')
        {
            const u8 c = static_cast<u8>(p[i]);
            if (c < 0x20u || c > 0x7Eu || c == '\\')
                return false;
            continue;
        }
        const u32 n = i - comp;
        if (n == 0 || (n == 1 && p[comp] == '.') || (n == 2 && p[comp] == '.' && p[comp + 1] == '.'))
            return false;
        comp = i + 1;
    }
    return true;
}

/// "TRASH/META/<8 hex>.ORG" for trash leaf `leaf`. False (out untouched)
/// for an empty leaf or `cap < kSidecarPathCap`.
DUETOS_NO_SANITIZE_WRAP inline bool SidecarPath(const char* leaf, char* out, u32 cap)
{
    if (leaf == nullptr || leaf[0] == '\0' || out == nullptr || cap < kSidecarPathCap)
        return false;
    u32 h = 0x811C9DC5u;
    for (const char* p = leaf; *p != '\0'; ++p)
    {
        h ^= static_cast<u8>(UpperAscii(*p));
        h *= 0x01000193u;
    }
    constexpr char kHex[] = "0123456789ABCDEF";
    u32 o = 0;
    for (const char* p = kMetaDir; *p != '\0'; ++p)
        out[o++] = *p;
    out[o++] = '/';
    for (u32 shift = 32; shift != 0; shift -= 4)
        out[o++] = kHex[(h >> (shift - 4)) & 0xFu];
    for (const char* p = ".ORG"; *p != '\0'; ++p)
        out[o++] = *p;
    out[o] = '\0';
    return true;
}

/// Encode the record for `leaf` trashed from `path`. Returns the byte count
/// (no NUL), or 0 if the path is unsafe, its leaf is not `leaf`, or `cap`
/// is too small.
inline u32 EncodeRecord(const char* leaf, const char* path, char* out, u32 cap)
{
    if (leaf == nullptr || path == nullptr || out == nullptr)
        return 0;
    u32 llen = 0;
    while (leaf[llen] != '\0')
        ++llen;
    u32 plen = 0;
    while (path[plen] != '\0')
        ++plen;
    if (llen == 0 || plen == 0 || plen >= kPathCap || !PathIsSafe(path, plen))
        return 0;
    const u32 ls = LeafStart(path, plen);
    if (!EqCiN(path + ls, plen - ls, leaf))
        return 0;
    if (5 + llen + 1 + plen + 1 > cap)
        return 0;
    u32 o = 0;
    for (const char* m = "DTO1\n"; *m != '\0'; ++m)
        out[o++] = *m;
    for (u32 i = 0; i < llen; ++i)
        out[o++] = leaf[i];
    out[o++] = '\n';
    for (u32 i = 0; i < plen; ++i)
        out[o++] = path[i];
    out[o++] = '\n';
    return o;
}

/// Decode a record read from disk for trash entry `expect_leaf` into
/// `out_path` (volume-relative, no leading '/'). False (out_path[0] = NUL)
/// on any defect listed above.
inline bool DecodeRecord(const char* buf, u32 len, const char* expect_leaf, char* out_path, u32 out_cap)
{
    if (out_path == nullptr || out_cap == 0)
        return false;
    out_path[0] = '\0';
    if (buf == nullptr || expect_leaf == nullptr || len < 5)
        return false;
    const char kMagic[] = "DTO1\n";
    for (u32 i = 0; i < 5; ++i)
    {
        if (buf[i] != kMagic[i])
            return false;
    }
    u32 p = 5;
    const u32 leaf_start = p;
    while (p < len && buf[p] != '\n')
        ++p;
    if (p >= len || !EqCiN(buf + leaf_start, p - leaf_start, expect_leaf))
        return false;
    ++p;
    const u32 path_start = p;
    while (p < len && buf[p] != '\n')
        ++p;
    if (p >= len || p + 1 != len)
        return false;
    const u32 path_len = p - path_start;
    const char* path = buf + path_start;
    if (path_len == 0 || !PathIsSafe(path, path_len))
        return false;
    const u32 ls = LeafStart(path, path_len);
    if (!EqCiN(path + ls, path_len - ls, expect_leaf))
        return false;
    const u32 skip = (path[0] == '/') ? 1u : 0u;
    if (path_len - skip + 1 > out_cap)
        return false;
    u32 o = 0;
    for (u32 k = skip; k < path_len; ++k)
        out_path[o++] = path[k];
    out_path[o] = '\0';
    return true;
}

} // namespace duetos::apps::trash::origin
