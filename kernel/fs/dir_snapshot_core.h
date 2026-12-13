#pragma once

#include "fs/fat32.h"
#include "fs/ramfs.h"
#include "util/types.h"

/*
 * DuetOS — freestanding directory-snapshot core logic.
 *
 * Pure operations over caller-supplied snapshot slot arrays, FAT32
 * directory entries, and Ramfs nodes (no Process, SpinLock, MMIO, or
 * heap globals). Shared verbatim between `kernel/fs/dir_snapshot.cpp`
 * and `tests/host/test_dir_snapshot.cpp`.
 */

namespace duetos::fs
{

/// Largest directory a snapshot holds. A backend fill starts at
/// `kDirSnapshotInitialCap` slots and doubles while it fills the buffer, so a
/// small directory costs one small allocation; a directory with more than
/// `kDirSnapshotEntryMax` entries fails the open (`kDirSnapshotOverflow`)
/// instead of silently ending early.
// GAP: directories over kDirSnapshotEntryMax entries fail to open (the snapshot
// is one array, not a backend cursor) — revisit when a cursor-based refill lands.
inline constexpr u32 kDirSnapshotEntryMax = 4096;
inline constexpr u32 kDirSnapshotInitialCap = 256;

/// `DirSnapshotCollect` results.
inline constexpr i64 kDirSnapshotOk = 0;
inline constexpr i64 kDirSnapshotFailed = -1;
inline constexpr i64 kDirSnapshotOverflow = -2;

struct DirSnapshotEntry
{
    char name[64];
    u32 attributes;
    u64 size_bytes;
};

struct DirSnapshotSlot
{
    bool in_use;
    u32 entry_count;
    u32 next_index;
    void* entries;
    char path[64];
};

/// Strip a leading `/disk/<idx>/` prefix; on hit, set `*out_volume_idx`,
/// `*out_is_disk = true`, and return a pointer past the prefix. On miss,
/// `*out_is_disk = false` and `path` is returned unchanged.
inline const char* StripDiskPrefix(const char* path, u32& out_volume_idx, bool& out_is_disk)
{
    out_is_disk = false;
    if (path == nullptr)
        return nullptr;
    const char* p = path;
    if (p[0] != '/' || p[1] != 'd' || p[2] != 'i' || p[3] != 's' || p[4] != 'k' || p[5] != '/')
        return path;
    p += 6;
    u32 idx = 0;
    bool any = false;
    while (*p >= '0' && *p <= '9')
    {
        const u32 digit = static_cast<u32>(*p - '0');
        if (idx > (0xFFFFFFFFu - digit) / 10u)
            return path;
        idx = idx * 10u + digit;
        ++p;
        any = true;
    }
    if (!any)
        return path;
    if (*p != '/' && *p != '\0')
        return path;
    out_volume_idx = idx;
    out_is_disk = true;
    return (*p == '\0') ? p : (p + 1);
}

/// Walk one path component against `dir`'s children.
inline const RamfsNode* RamfsLookupChild(const RamfsNode* dir, const char* name, u32 name_len)
{
    if (dir == nullptr || dir->children == nullptr || name == nullptr)
        return nullptr;
    for (u32 i = 0;; ++i)
    {
        const RamfsNode* child = dir->children[i];
        if (child == nullptr)
            break;
        const char* child_name = child->name;
        if (child_name == nullptr)
            continue;
        u32 j = 0;
        while (j < name_len && child_name[j] == name[j] && child_name[j] != '\0')
            ++j;
        if (j == name_len && child_name[j] == '\0')
            return child;
    }
    return nullptr;
}

/// Resolve a slash-delimited path against `root`. Empty or "/" returns `root`.
inline const RamfsNode* RamfsResolvePath(const RamfsNode* root, const char* path)
{
    if (root == nullptr || path == nullptr)
        return nullptr;
    const RamfsNode* cur = root;
    while (*path == '/')
        ++path;
    while (*path != '\0' && cur != nullptr)
    {
        const char* start = path;
        while (*path != '\0' && *path != '/')
            ++path;
        const u32 len = static_cast<u32>(path - start);
        if (len > 0)
            cur = RamfsLookupChild(cur, start, len);
        while (*path == '/')
            ++path;
    }
    return cur;
}

/// Populate `buf[0..cap)` from a Ramfs directory node. Returns false if `dir`
/// is null, not a directory, or `buf` is null.
inline bool PopulateRamfsEntries(const RamfsNode* dir, fat32::DirEntry* buf, u32 cap, u32& out_count)
{
    if (dir == nullptr || dir->type != RamfsNodeType::kDir || buf == nullptr || cap == 0)
        return false;
    u32 n = 0;
    if (dir->children != nullptr)
    {
        for (u32 i = 0; n < cap; ++i)
        {
            const RamfsNode* child = dir->children[i];
            if (child == nullptr)
                break;
            fat32::DirEntry& slot = buf[n];
            for (u32 j = 0; j < sizeof(slot.name); ++j)
                slot.name[j] = 0;
            const char* child_name = child->name;
            if (child_name != nullptr)
            {
                u32 ci = 0;
                while (child_name[ci] != '\0' && ci + 1 < sizeof(slot.name))
                {
                    slot.name[ci] = child_name[ci];
                    ++ci;
                }
            }
            slot.attributes = (child->type == RamfsNodeType::kDir) ? 0x10u : 0x20u;
            slot.first_cluster = 0;
            slot.size_bytes = static_cast<u32>(child->file_size);
            slot.mtime_date = 0;
            slot.mtime_time = 0;
            ++n;
        }
    }
    out_count = n;
    return true;
}

inline void DirSnapshotCopyEntry(const fat32::DirEntry& e, DirSnapshotEntry& out_entry)
{
    for (u32 i = 0; i < sizeof(out_entry.name); ++i)
        out_entry.name[i] = 0;
    u32 ci = 0;
    while (ci + 1 < sizeof(out_entry.name) && e.name[ci] != '\0')
    {
        out_entry.name[ci] = e.name[ci];
        ++ci;
    }
    out_entry.attributes = static_cast<u32>(e.attributes);
    out_entry.size_bytes = static_cast<u64>(e.size_bytes);
}

/// Snapshot a whole directory through a capacity-bounded backend fill.
///
/// `fill(cap, entries, count)` allocates an array of `cap` entries, fills at
/// most `cap` of them, and returns < 0 on failure (owning nothing then). A
/// fill that used every slot may have cut the listing short, so the buffer is
/// freed through `free_entries(entries)` and the fill re-runs with twice the
/// capacity, up to a final probe of `kDirSnapshotEntryMax + 1` slots: filling
/// that probe means the directory is too large (`kDirSnapshotOverflow`).
/// On `kDirSnapshotOk` the caller owns `out_entries` (`out_count` entries).
/// Re-running a fill re-reads the directory, so a listing is one consistent
/// pass of the backend, never a splice of two passes.
template <typename Fill, typename FreeEntries>
inline i64 DirSnapshotCollect(Fill&& fill, FreeEntries&& free_entries, fat32::DirEntry*& out_entries, u32& out_count)
{
    out_entries = nullptr;
    out_count = 0;
    u32 cap = kDirSnapshotInitialCap;
    for (;;)
    {
        fat32::DirEntry* entries = nullptr;
        u32 count = 0;
        if (fill(cap, entries, count) < 0)
            return kDirSnapshotFailed;
        if (entries == nullptr || count > cap)
        {
            free_entries(entries);
            return kDirSnapshotFailed;
        }
        if (count < cap)
        {
            out_entries = entries;
            out_count = count;
            return kDirSnapshotOk;
        }
        free_entries(entries);
        if (cap > kDirSnapshotEntryMax)
            return kDirSnapshotOverflow;
        cap = (cap >= kDirSnapshotEntryMax / 2u) ? (kDirSnapshotEntryMax + 1u) : (cap * 2u);
    }
}

template <typename Slot> inline i32 DirSnapshotSlotReserve(Slot* slots, u32 cap)
{
    if (slots == nullptr)
        return -1;
    for (u32 i = 0; i < cap; ++i)
    {
        if (!slots[i].in_use)
        {
            slots[i].in_use = true;
            slots[i].entry_count = 0;
            slots[i].next_index = 0;
            slots[i].entries = nullptr;
            slots[i].path[0] = '\0';
            return static_cast<i32>(i);
        }
    }
    return -1;
}

template <typename Slot> inline void DirSnapshotSlotAbort(Slot* slots, u32 cap, u32 slot)
{
    if (slots == nullptr || slot >= cap)
        return;
    Slot& row = slots[slot];
    if (row.in_use && row.entries == nullptr)
    {
        row.in_use = false;
        row.entry_count = 0;
        row.next_index = 0;
        row.path[0] = '\0';
    }
}

template <typename Slot>
inline bool DirSnapshotSlotPublish(Slot* slots, u32 cap, u32 slot, fat32::DirEntry* entries, u32 count,
                                   const char* rel_path)
{
    if (slots == nullptr || slot >= cap || entries == nullptr)
        return false;
    Slot& dh = slots[slot];
    if (!dh.in_use || dh.entries != nullptr)
        return false;
    dh.entry_count = count;
    dh.next_index = 0;
    dh.entries = entries;
    const char* rel = (rel_path != nullptr) ? rel_path : "/";
    u32 pi = 0;
    for (; pi + 1 < sizeof(dh.path) && rel[pi] != '\0'; ++pi)
        dh.path[pi] = rel[pi];
    dh.path[pi] = '\0';
    return true;
}

template <typename Slot>
inline i32 DirSnapshotSlotPeek(const Slot* slots, u32 cap, u32 slot, DirSnapshotEntry* out_entry,
                               u32* out_expected_index, void** out_entries_token)
{
    if (slots == nullptr || slot >= cap || out_entry == nullptr)
        return -1;
    const Slot& dh = slots[slot];
    if (!dh.in_use || dh.entries == nullptr)
        return -1;
    if (dh.next_index >= dh.entry_count)
        return 0;

    const auto* entries = static_cast<const fat32::DirEntry*>(dh.entries);
    const u32 idx = dh.next_index;
    DirSnapshotCopyEntry(entries[idx], *out_entry);
    if (out_expected_index != nullptr)
        *out_expected_index = idx;
    if (out_entries_token != nullptr)
        *out_entries_token = dh.entries;
    return 1;
}

template <typename Slot>
inline bool DirSnapshotSlotCommitAdvance(Slot* slots, u32 cap, u32 slot, u32 expected_index,
                                         void* expected_entries_token)
{
    if (slots == nullptr || slot >= cap)
        return false;
    Slot& dh = slots[slot];
    if (!dh.in_use || dh.entries != expected_entries_token || dh.next_index != expected_index)
        return false;
    ++dh.next_index;
    return true;
}

template <typename Slot> inline i32 DirSnapshotSlotNext(Slot* slots, u32 cap, u32 slot, DirSnapshotEntry* out_entry)
{
    u32 expected_idx = 0;
    void* entries_tok = nullptr;
    const i32 peek = DirSnapshotSlotPeek(slots, cap, slot, out_entry, &expected_idx, &entries_tok);
    if (peek <= 0)
        return peek;
    if (!DirSnapshotSlotCommitAdvance(slots, cap, slot, expected_idx, entries_tok))
        return -1;
    return 1;
}

template <typename Slot> inline i32 DirSnapshotSlotRewind(Slot* slots, u32 cap, u32 slot)
{
    if (slots == nullptr || slot >= cap)
        return -1;
    Slot& dh = slots[slot];
    if (!dh.in_use || dh.entries == nullptr)
        return -1;
    dh.next_index = 0;
    return 0;
}

template <typename Slot> inline void* DirSnapshotSlotDetach(Slot* slots, u32 cap, u32 slot)
{
    if (slots == nullptr || slot >= cap)
        return nullptr;
    Slot& dh = slots[slot];
    if (!dh.in_use || dh.entries == nullptr)
        return nullptr;
    void* const detached = dh.entries;
    dh.entries = nullptr;
    dh.in_use = false;
    dh.entry_count = 0;
    dh.next_index = 0;
    dh.path[0] = '\0';
    return detached;
}

} // namespace duetos::fs
