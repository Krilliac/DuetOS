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
// GAP: a single-pass snapshot (every backend except a windowed FAT32 directory
// opened through DirSnapshotOpen) is one array: a directory over
// kDirSnapshotEntryMax entries fails to open there. DirSnapshotCollectNode
// callers and Linux dirfds (DirSnapshotOpenFull, read directly by getdents with
// no refill) stay on this path for FAT32 too.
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

/// `DirSnapshotSlotPeek` / `DirSnapshotSlotNext` result: the current window is
/// drained but the directory has more records; the caller fetches the next
/// window (no lock held) and installs it with `DirSnapshotSlotInstallWindow`.
inline constexpr i32 kDirSnapshotPeekRefill = 2;

struct DirSnapshotSlot
{
    bool in_use;
    u32 entry_count;
    u32 next_index;
    void* entries;
    char path[64];
    // Windowed (cursor-backed) listing, FAT32 directories only. `entries` then
    // holds ONE window of the directory; `cursor_next` is the raw-record resume
    // ordinal that follows it and `cursor_more` says more records exist.
    // `window_start` is the ordinal this window started at (0 = the first
    // window, which Rewind keeps).
    bool cursor_more;
    u32 cursor_volume;
    u32 cursor_dir;
    u64 cursor_next;
    u64 window_start;
    u64 cursor_slot_pos; // identity of the directory itself (0 = root / none)
    u64 cursor_slot_gen;
    // Incremented by every Reserve and never reset: a refill that started
    // against a previous incarnation of this slot (closed, reopened, with the
    // allocator handing back the same window pointer) never installs.
    u64 epoch;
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

template <typename Slot> inline void DirSnapshotSlotClearCursor(Slot& row)
{
    row.cursor_more = false;
    row.cursor_volume = 0;
    row.cursor_dir = 0;
    row.cursor_next = 0;
    row.window_start = 0;
    row.cursor_slot_pos = 0;
    row.cursor_slot_gen = 0;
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
            DirSnapshotSlotClearCursor(slots[i]);
            ++slots[i].epoch;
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
        DirSnapshotSlotClearCursor(row);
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
    DirSnapshotSlotClearCursor(dh);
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
        return dh.cursor_more ? kDirSnapshotPeekRefill : 0;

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
    if (peek != 1)
        return peek; // 0 = end, < 0 = error, kDirSnapshotPeekRefill = fetch the next window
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
    if (dh.window_start != 0)
    {
        // The first window is gone: restart the cursor at record 0 and let
        // the next Peek refill (the drained window stays until it is replaced).
        dh.entry_count = 0;
        dh.cursor_next = 0;
        dh.cursor_more = true;
        dh.window_start = 0;
    }
    return 0;
}

/// Publish the FIRST window of a cursor-backed directory listing. `next` is
/// the resume ordinal after the window and `more` whether records remain.
template <typename Slot>
inline bool DirSnapshotSlotPublishWindow(Slot* slots, u32 cap, u32 slot, fat32::DirEntry* entries, u32 count,
                                         const char* rel_path, u32 volume, u32 dir_cluster, u64 dir_slot_pos,
                                         u64 dir_slot_gen, u64 next, bool more)
{
    if (!DirSnapshotSlotPublish(slots, cap, slot, entries, count, rel_path))
        return false;
    Slot& dh = slots[slot];
    dh.cursor_more = more;
    dh.cursor_volume = volume;
    dh.cursor_dir = dir_cluster;
    dh.cursor_slot_pos = dir_slot_pos;
    dh.cursor_slot_gen = dir_slot_gen;
    dh.cursor_next = next;
    dh.window_start = 0;
    return true;
}

/// Install the window fetched (with no lock held) after a
/// kDirSnapshotPeekRefill. Installs only if the slot is still the same
/// incarnation (`expected_epoch`), still holds the drained window
/// (`expected_token`), still waits at `expected_next` and still has more
/// records; otherwise nothing changes and `*installed` is false. Returns the
/// replaced window buffer (the caller frees it outside the lock; nullptr when
/// nothing was installed).
template <typename Slot>
inline void* DirSnapshotSlotInstallWindow(Slot* slots, u32 cap, u32 slot, u64 expected_epoch, void* expected_token,
                                          u64 expected_next, fat32::DirEntry* entries, u32 count, u64 next, bool more,
                                          bool* installed)
{
    if (installed != nullptr)
        *installed = false;
    if (slots == nullptr || slot >= cap || entries == nullptr)
        return nullptr;
    Slot& dh = slots[slot];
    if (!dh.in_use || dh.epoch != expected_epoch || dh.entries != expected_token || dh.next_index < dh.entry_count ||
        !dh.cursor_more || dh.cursor_next != expected_next)
        return nullptr;
    void* const old = dh.entries;
    dh.entries = entries;
    dh.entry_count = count;
    dh.next_index = 0;
    dh.window_start = expected_next;
    dh.cursor_next = next;
    dh.cursor_more = more;
    if (installed != nullptr)
        *installed = true;
    return old;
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
    DirSnapshotSlotClearCursor(dh);
    return detached;
}

} // namespace duetos::fs
