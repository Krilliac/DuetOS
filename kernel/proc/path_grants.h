#pragma once

#include "util/types.h"

/*
 * DuetOS - per-process path grants: the few FAT32 folders a sandboxed app may
 * reach although its root (fs::RamfsSandboxRoot) shows it no disk at all.
 *
 * An app the user starts from Files, Start or the shell is untrusted: it runs
 * with core::CapSetUserLaunch() (no kCapFsWrite, and a ceiling that keeps it
 * that way) in the sandbox root. The launcher (proc/user_launch.h) adds up to
 * two grants before the process is published:
 *   - the app's own folder, read-only;
 *   - /APPDATA/<id>, its private data folder, read and write.
 *
 * Rules the rest of the kernel relies on:
 *   - A grant names a volume incarnation plus a canonical volume-relative
 *     directory. A remounted or replaced volume matches no grant.
 *   - Matching happens on the canonical path the mount layer produced (no
 *     "..", no ".", single '/'), by whole components, ASCII case-insensitive
 *     like the FAT32 driver. Short (8.3) aliases and '\' never match, so an
 *     odd spelling is refused rather than resolved.
 *   - Only FAT32 is granted. FAT32 has no symbolic or hard links, so a path
 *     under the prefix cannot lead out of it.
 *   - A write grant covers what lies below the folder, not the folder itself.
 *   - A write grant ends with its account's turn at the desktop: when another
 *     account signs in at the local console, every write grant given before
 *     that matches nothing, for good (PathGrantsCurrent). The programs of the
 *     account before are ended then, but have a few seconds to close
 *     (proc/desktop_turn.h); this holds until the last one is gone. The same
 *     account coming back keeps the grants, and so does a login on COM1 or drsh.
 *   - A table is written once, while the process is still private, and only
 *     read afterwards, so readers take no lock. Children copy the parent's
 *     table and can never add to it.
 *   - A process that holds a write grant changes files through that grant and
 *     nowhere else (ProcessWritesLimitedToGrants, fs/vfs.cpp).
 *
 * Pure and freestanding; shared with tests/host/test_app_path_grants.cpp.
 */

namespace duetos::core
{

inline constexpr u32 kPathGrantMax = 2;
inline constexpr u32 kPathGrantPrefixCap = 256;

/// Bit in Win32FileHandle::granted_access, set by the file routes and never by
/// a caller: the row was opened or created under the process's own write
/// grant, which stands in for kCapFsWrite on writes through it. No FILE_* or
/// generic right (fs/win32_file_access.h) uses the bit.
inline constexpr u32 kPathGrantWriteRow = 0x08000000;

enum class PathGrantAccess : u8
{
    None = 0,
    ReadFiles, ///< the regular files directly in the folder; a subfolder's name, never its contents
    ReadTree,  ///< everything below the folder
    Write,     ///< read, create, change and delete everything below the folder
};

struct PathGrant
{
    u64 mount_incarnation; ///< fat32::Fat32VolumeMountIncarnation at launch, never 0
    u32 volume;            ///< FAT32 volume index
    u32 prefix_len;
    PathGrantAccess access;
    char prefix[kPathGrantPrefixCap]; ///< "/DIR/SUB": canonical, no trailing '/'
};

struct PathGrantTable
{
    u32 count;
    u64 epoch; ///< PathGrantEpochNow() at launch
    PathGrant grants[kPathGrantMax];
};

namespace path_grant_detail
{
/// How often a session at the local console opened for another account than
/// the one before. Atomic.
inline constinit u64 g_epoch = 0;
} // namespace path_grant_detail

inline u64 PathGrantEpochNow()
{
    return __atomic_load_n(&path_grant_detail::g_epoch, __ATOMIC_ACQUIRE);
}

/// Another account signs in at the local console (AuthLoginOn, under the auth
/// lock). A launcher reads the epoch first and the account's name second. Any
/// context.
inline void PathGrantEpochAdvance()
{
    (void)__atomic_add_fetch(&path_grant_detail::g_epoch, 1, __ATOMIC_ACQ_REL);
}

/// False once another account has signed in at the desktop since the launch. A write
/// that passed this check just before the change may still finish.
inline bool PathGrantsCurrent(const PathGrantTable& table)
{
    return table.epoch == PathGrantEpochNow();
}

namespace path_grant_detail
{

inline constexpr char Upper(char c)
{
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c;
}

inline constexpr u32 Length(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

/// True when the first component of `path` ("/A/B", no leading '/' needed)
/// equals `name`. `*out_rest` gets what follows it ("" or "/B").
inline constexpr bool TakeComponent(const char* path, const char* name, const char** out_rest)
{
    if (*path == '/')
        ++path;
    u32 i = 0;
    for (; name[i] != '\0'; ++i)
    {
        if (Upper(path[i]) != Upper(name[i]))
            return false;
    }
    if (path[i] != '\0' && path[i] != '/')
        return false;
    *out_rest = path + i;
    return true;
}

} // namespace path_grant_detail

/// True for "/A" or "/A/B": absolute, no empty, "." or ".." component, no
/// trailing '/', no '\', and at least one component (never the volume root).
inline constexpr bool PathGrantPathIsCanonical(const char* path)
{
    if (path == nullptr || path[0] != '/' || path[1] == '\0')
        return false;
    u32 comp = 0; // length of the current component
    bool dots = true;
    for (u32 i = 1;; ++i)
    {
        const char c = path[i];
        if (c == '\\')
            return false;
        if (c == '/' || c == '\0')
        {
            if (comp == 0 || (dots && comp <= 2))
                return false;
            if (c == '\0')
                return true;
            comp = 0;
            dots = true;
            continue;
        }
        dots = dots && c == '.';
        ++comp;
    }
}

/// Append one grant. False (table unchanged) on a full table, an access of
/// None, an unpinned volume, or a prefix that is not canonical or too long.
inline constexpr bool PathGrantTableAdd(PathGrantTable& table, u32 volume, u64 mount_incarnation, const char* prefix,
                                        PathGrantAccess access)
{
    if (table.count >= kPathGrantMax || access == PathGrantAccess::None || mount_incarnation == 0 ||
        !PathGrantPathIsCanonical(prefix))
        return false;
    const u32 len = path_grant_detail::Length(prefix);
    if (len >= kPathGrantPrefixCap)
        return false;
    PathGrant& g = table.grants[table.count];
    g.mount_incarnation = mount_incarnation;
    g.volume = volume;
    g.prefix_len = len;
    g.access = access;
    for (u32 i = 0; i <= len; ++i)
        g.prefix[i] = prefix[i];
    ++table.count;
    return true;
}

inline constexpr bool PathGrantTableHasWrite(const PathGrantTable& table)
{
    for (u32 i = 0; i < table.count && i < kPathGrantMax; ++i)
    {
        if (table.grants[i].access == PathGrantAccess::Write)
            return true;
    }
    return false;
}

inline constexpr bool PathGrantTablesEqual(const PathGrantTable& a, const PathGrantTable& b)
{
    if (a.count != b.count || a.epoch != b.epoch)
        return false;
    for (u32 i = 0; i < a.count && i < kPathGrantMax; ++i)
    {
        const PathGrant& x = a.grants[i];
        const PathGrant& y = b.grants[i];
        if (x.mount_incarnation != y.mount_incarnation || x.volume != y.volume || x.prefix_len != y.prefix_len ||
            x.access != y.access)
            return false;
        for (u32 k = 0; k < x.prefix_len; ++k)
        {
            if (x.prefix[k] != y.prefix[k])
                return false;
        }
    }
    return true;
}

/// What the table allows on `path` (canonical, volume-relative) of the live
/// volume (`volume`, `mount_incarnation`): None, ReadFiles, ReadTree or Write.
/// ReadFiles = a direct child of such a folder: the caller must still refuse it
/// unless it is a regular file, which the path alone does not tell. A write
/// grant that is no longer current gives nothing, not even reading.
inline PathGrantAccess PathGrantLookup(const PathGrantTable& table, u32 volume, u64 mount_incarnation, const char* path)
{
    if (mount_incarnation == 0 || !PathGrantPathIsCanonical(path))
        return PathGrantAccess::None;
    const bool current = PathGrantsCurrent(table);
    PathGrantAccess best = PathGrantAccess::None;
    for (u32 i = 0; i < table.count && i < kPathGrantMax; ++i)
    {
        const PathGrant& g = table.grants[i];
        if (g.volume != volume || g.mount_incarnation != mount_incarnation ||
            (g.access == PathGrantAccess::Write && !current))
            continue;
        u32 k = 0;
        while (k < g.prefix_len && path[k] != '\0' &&
               path_grant_detail::Upper(path[k]) == path_grant_detail::Upper(g.prefix[k]))
            ++k;
        if (k != g.prefix_len || (path[k] != '\0' && path[k] != '/'))
            continue;
        PathGrantAccess here = g.access;
        if (path[k] == '\0')
        {
            here = PathGrantAccess::ReadTree; // the folder itself: list and stat, never change
        }
        else if (g.access == PathGrantAccess::ReadFiles)
        {
            for (u32 j = k + 1; path[j] != '\0'; ++j)
            {
                if (path[j] == '/')
                    here = PathGrantAccess::None;
            }
        }
        if (here > best)
            best = here;
    }
    return best;
}

/// The profile folders Win32 programs are told to save into
/// ("/Users/<name>/AppData/Roaming|Local|LocalLow/...", what shell32 and the
/// CRT report under X:\) stand for the app's data folder. Writes
/// "<data folder>/Roaming/..." into `out` and returns true when `path` is one
/// of them and the table has a data folder.
inline constexpr bool PathGrantRedirectProfile(const PathGrantTable& table, const char* path, char* out, u32 cap)
{
    using namespace path_grant_detail;
    const char* rest = nullptr;
    if (!PathGrantPathIsCanonical(path) || !TakeComponent(path, "Users", &rest) || *rest != '/')
        return false;
    ++rest;
    while (*rest != '\0' && *rest != '/')
        ++rest; // any account name: the folder belongs to the app, not to the name it asks for
    const char* tail = nullptr;
    if (*rest != '/' || !TakeComponent(rest, "AppData", &tail) || *tail != '/')
        return false;
    const char* after = nullptr;
    if (!TakeComponent(tail, "Roaming", &after) && !TakeComponent(tail, "Local", &after) &&
        !TakeComponent(tail, "LocalLow", &after))
        return false;
    for (u32 i = 0; i < table.count && i < kPathGrantMax; ++i)
    {
        const PathGrant& g = table.grants[i];
        if (g.access != PathGrantAccess::Write)
            continue;
        const u32 tail_len = Length(tail);
        if (g.prefix_len + tail_len >= cap)
            return false;
        for (u32 k = 0; k < g.prefix_len; ++k)
            out[k] = g.prefix[k];
        for (u32 k = 0; k <= tail_len; ++k)
            out[g.prefix_len + k] = tail[k];
        return true;
    }
    return false;
}

/// How much of the folder `dir` (canonical, volume-relative; "/" = root) an
/// app that lives in it may read.
///   - None for the volume root, for folders the system or the desktop apps
///     keep private data in, and for folders where a user's unrelated files
///     collect (an installer in DOWNLOAD must not read the other downloads);
///   - ReadFiles for /APPS, which holds many apps side by side;
///   - ReadTree otherwise.
inline constexpr PathGrantAccess PathGrantAppFolderAccess(const char* dir)
{
    using namespace path_grant_detail;
    // Everything below these top-level folders is private to someone else.
    constexpr const char* kPrivateTrees[] = {"APPDATA", "NOTES", "CALENDAR", "BOOKMARK", "TRASH", "BOOT",
                                             "EFI",     "ETC",   "VAR",      "ROOT",     "SYSTEM"};
    // A folder with one of these names, wherever it is, is a shared pile.
    constexpr const char* kSharedNames[] = {"DOWNLOAD", "DOWNLOADS", "DOCUMENTS", "DESKTOP", "PICTURES", "MUSIC",
                                            "VIDEOS",   "USERS",     "HOME",      "TEMP",    "TMP",      "UNZIP"};
    if (!PathGrantPathIsCanonical(dir))
        return PathGrantAccess::None;
    const char* rest = nullptr;
    for (const char* name : kPrivateTrees)
    {
        if (TakeComponent(dir, name, &rest))
            return PathGrantAccess::None;
    }
    u32 last = 0;
    u32 depth = 0;
    for (u32 i = 0; dir[i] != '\0'; ++i)
    {
        if (dir[i] == '/')
        {
            last = i;
            ++depth;
        }
    }
    for (const char* name : kSharedNames)
    {
        if (TakeComponent(dir + last, name, &rest))
            return PathGrantAccess::None;
    }
    // "/USERS/<name>" and "/HOME/<name>" are a whole home folder.
    if (depth == 2 && (TakeComponent(dir, "USERS", &rest) || TakeComponent(dir, "HOME", &rest)))
        return PathGrantAccess::None;
    if (depth == 1 && TakeComponent(dir, "APPS", &rest))
        return PathGrantAccess::ReadFiles;
    return PathGrantAccess::ReadTree;
}

} // namespace duetos::core
