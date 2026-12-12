#pragma once

#include "util/types.h"

/*
 * DuetOS Files: exact volume-path building (pure, freestanding; hosted-
 * testable). Context: any; no state, no allocation.
 *
 * Files keeps the name of every folder it descended into and builds a
 * volume path ("/DIR/SUB/NAME.EXT") for trash, rename, drag-and-drop and
 * PE launch (where the path also picks the side-by-side DLL directory).
 * A path built from a name that is not known exactly can name a DIFFERENT
 * file (a sibling folder whose name equals the cut-off one), so every
 * builder here refuses instead of truncating:
 *   - the FAT32 decoder copies a long name into a fixed buffer
 *     (DirEntry::name) and cuts it there, so a name that fills the buffer
 *     (length >= cap - 1) may have been cut and is treated as inexact;
 *   - a folder frame Files reconstructed (not copied from the entry) is
 *     marked inexact by the caller;
 *   - an output buffer that is too small is Overflow, never a cut path.
 */

namespace duetos::apps::files::path
{

enum class PathStatus : u8
{
    Ok,
    InexactFolder, // a folder name is not known exactly (cut or reconstructed)
    InexactName,   // the leaf name may have been cut by the decoder
    Overflow,      // the exact path does not fit the output buffer
    Invalid,       // empty / null arguments
};

/// Deepest folder stack Files keeps (and so builds paths for).
inline constexpr u32 kMaxFolderDepth = 8;

/// True when `name` fills a decoder buffer of `name_cap` bytes (NUL
/// included) and therefore may have been cut.
inline bool NameMayBeTruncated(const char* name, u32 name_cap)
{
    u32 len = 0;
    while (name[len] != '\0' && len < name_cap)
        ++len;
    return name_cap == 0 || len + 1 >= name_cap;
}

/// Largest path BuildExactPath can produce for `max_depth` folders of names
/// decoded into `name_cap`-byte buffers: '/' + each name + '/' + leaf + NUL.
constexpr u32 MaxExactPathBytes(u32 max_depth, u32 name_cap)
{
    return 1u + max_depth * name_cap + name_cap + 1u;
}

/// Build "/d0/.../d{depth-1}/leaf" into `out`. At depth 0 the result is
/// "/leaf", or the bare "leaf" when `slash_at_root` is false. `exact[d]`
/// says frame d's name was copied from its directory entry. On any status
/// but Ok, `out[0] == '\0'` (when `out_cap > 0`).
inline PathStatus BuildExactPath(const char* const* dirs, const bool* exact, u32 depth, const char* leaf, u32 name_cap,
                                 bool slash_at_root, char* out, u32 out_cap)
{
    if (out == nullptr || out_cap == 0)
        return PathStatus::Invalid;
    out[0] = '\0';
    if (leaf == nullptr || leaf[0] == '\0' || (depth > 0 && (dirs == nullptr || exact == nullptr)))
        return PathStatus::Invalid;
    for (u32 d = 0; d < depth; ++d)
    {
        if (dirs[d] == nullptr || dirs[d][0] == '\0' || !exact[d] || NameMayBeTruncated(dirs[d], name_cap))
            return PathStatus::InexactFolder;
    }
    if (NameMayBeTruncated(leaf, name_cap))
        return PathStatus::InexactName;

    u32 o = 0;
    const auto put = [&](char c) -> bool
    {
        if (o + 1 >= out_cap)
            return false;
        out[o++] = c;
        return true;
    };
    bool ok = true;
    if (depth > 0 || slash_at_root)
        ok = put('/');
    for (u32 d = 0; ok && d < depth; ++d)
    {
        for (u32 i = 0; ok && dirs[d][i] != '\0'; ++i)
            ok = put(dirs[d][i]);
        ok = ok && put('/');
    }
    for (u32 i = 0; ok && leaf[i] != '\0'; ++i)
        ok = put(leaf[i]);
    if (!ok)
    {
        out[0] = '\0';
        return PathStatus::Overflow;
    }
    out[o] = '\0';
    return PathStatus::Ok;
}

} // namespace duetos::apps::files::path
