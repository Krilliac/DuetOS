#pragma once

#include "util/types.h"

/*
 * Main-drive name index for the shell search.
 *
 * The Duet start menu and the Quick Launcher find folders and files of the
 * main drive ("/duetfs/...") by name. Their catalogs are filled under the
 * compositor lock, where the volume must not be walked, so the walk runs
 * elsewhere (the 1 Hz UI ticker, DriveIndexRefresh) and publishes a small
 * fixed table the overlays copy from when they open.
 *
 * Bounded on purpose: kDriveIndexMaxEntries rows, breadth-first, so the
 * folders near the root always make it and a large volume costs no more
 * than a small one. A path is listed only when it is exact: it fits a
 * search row (kDriveIndexPathCap) and is no deeper than Files can walk to
 * (kDriveIndexMaxDepth). `complete` is false when anything was left out.
 *
 * This header is the pure half (the walk over an abstract directory
 * reader, host-tested). drive_index.cpp binds it to the boot DuetFS volume.
 *
 * GAP: the main drive only, the first kDriveIndexMaxEntries names, at most
 * one second stale. No FAT or ramfs names and no file contents - revisit
 * with a per-volume index when Files can open those paths by name.
 */

namespace duetos::drivers::video
{

inline constexpr u32 kDriveIndexMaxEntries = 32u;
inline constexpr u32 kDriveIndexPathCap = 48u; // a search row's title (kQuickLauncherTitleCap)
inline constexpr u32 kDriveIndexNameCap = 64u; // one DuetFS name (kNameMax); longer is never produced
inline constexpr u32 kDriveIndexMaxDepth = 7u; // folders Files descends below the root (kDuetFsMaxFolders)
inline constexpr u32 kDriveIndexMaxChildrenPerDir = 256u;

struct DriveIndexEntry
{
    char path[kDriveIndexPathCap] = {}; // "/duetfs/etc/version"
    u32 node = 0u;                      // the volume's id for it; used by the walk only
    u8 depth = 0u;                      // 1 = directly under the root
    bool is_dir = false;
};

struct DriveIndex
{
    DriveIndexEntry entries[kDriveIndexMaxEntries] = {};
    u32 count = 0u;
    bool complete = true; // false: something on the drive is not listed
};

/// One child a directory reader hands the walk.
struct DriveDirChild
{
    u32 node = 0u;
    bool is_dir = false;
    u32 name_len = 0u;
    char name[kDriveIndexNameCap] = {};
};

namespace drive_index_detail
{

/// A name the index can show and Files can match: printable ASCII, no '/',
/// not "." or "..".
[[nodiscard]] constexpr bool NameIsListable(const DriveDirChild& c) noexcept
{
    if (c.name_len == 0u || c.name_len >= kDriveIndexNameCap)
    {
        return false;
    }
    if (c.name[0] == '.' && (c.name_len == 1u || (c.name_len == 2u && c.name[1] == '.')))
    {
        return false;
    }
    for (u32 i = 0u; i < c.name_len; ++i)
    {
        if (c.name[i] < 0x20 || c.name[i] > 0x7E || c.name[i] == '/')
        {
            return false;
        }
    }
    return true;
}

} // namespace drive_index_detail

/// Fill `out` with the folders and files under `root_node`, breadth-first.
/// `read_dir(dir_node, start, children, max, &got)` pages one directory:
/// it returns false on an error and sets `got` to 0 at the end. `mount` is
/// the path prefix of the root ("/duetfs"). No allocation; a few hundred
/// bytes of stack. Context: any that may read the volume; never under the
/// compositor lock.
template <typename ReadDir>
constexpr void BuildDriveIndex(const char* mount, u32 root_node, ReadDir&& read_dir, DriveIndex* out)
{
    if (out == nullptr)
    {
        return;
    }
    out->count = 0u;
    out->complete = true;

    // Row -1 is the root itself; every listed folder is walked in turn, so
    // the rows come out level by level.
    for (u32 next = 0u; next <= out->count; ++next)
    {
        const bool at_root = (next == 0u);
        const DriveIndexEntry* parent = at_root ? nullptr : &out->entries[next - 1u];
        if (parent != nullptr && !parent->is_dir)
        {
            continue;
        }
        const u32 dir_node = at_root ? root_node : parent->node;
        const u8 child_depth = static_cast<u8>(at_root ? 1u : parent->depth + 1u);
        if (child_depth > kDriveIndexMaxDepth)
        {
            out->complete = false; // deeper than Files walks
            continue;
        }
        const char* prefix = at_root ? mount : parent->path;
        u32 prefix_len = 0u;
        while (prefix[prefix_len] != '\0')
        {
            ++prefix_len;
        }

        u32 start = 0u;
        while (start < kDriveIndexMaxChildrenPerDir)
        {
            DriveDirChild batch[4] = {};
            u32 got = 0u;
            if (!read_dir(dir_node, start, batch, 4u, &got))
            {
                out->complete = false;
                break;
            }
            if (got == 0u)
            {
                break;
            }
            for (u32 i = 0u; i < got && i < 4u; ++i)
            {
                const DriveDirChild& c = batch[i];
                if (!drive_index_detail::NameIsListable(c) || prefix_len + 1u + c.name_len >= kDriveIndexPathCap)
                {
                    out->complete = false; // never a cut path: it would name another file
                    continue;
                }
                if (out->count >= kDriveIndexMaxEntries)
                {
                    out->complete = false;
                    return;
                }
                DriveIndexEntry& e = out->entries[out->count++];
                e = {};
                u32 at = 0u;
                for (; at < prefix_len; ++at)
                {
                    e.path[at] = prefix[at];
                }
                e.path[at++] = '/';
                for (u32 k = 0u; k < c.name_len; ++k)
                {
                    e.path[at++] = c.name[k];
                }
                e.path[at] = '\0';
                e.node = c.node;
                e.depth = child_depth;
                e.is_dir = c.is_dir;
            }
            start += got;
        }
        if (start >= kDriveIndexMaxChildrenPerDir)
        {
            out->complete = false;
        }
    }
}

// ---------------------------------------------------------------------------
// Kernel side (drive_index.cpp).
// ---------------------------------------------------------------------------

/// Walk the boot DuetFS volume and publish the result, or return at once when
/// nothing was written since the last walk. Takes the compositor
/// lock itself for the publish (a short copy), so the caller must not hold
/// it. UI-ticker task only: the scratch table it builds into has one writer.
void DriveIndexRefresh();

/// The last published index. Caller holds the compositor lock; the
/// reference is valid while it does.
const DriveIndex& DriveIndexPublished();

} // namespace duetos::drivers::video
