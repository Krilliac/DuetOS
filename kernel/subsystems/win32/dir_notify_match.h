#pragma once

/*
 * DuetOS - Win32 directory-notify path and volume matching helpers.
 *
 * Pure freestanding helpers shared by kernel/subsystems/win32/dir_syscall.cpp
 * and tests/host/test_kernel32_read_dir_changes.cpp so non-recursive child
 * delivery, recursive descendant delivery, leading-slash normalization
 * (FAT32 dir snapshots store "logs" while FsWatch publishes "/logs/new.txt"),
 * component-boundary isolation, volume isolation, and Win32 backslash-relative
 * FileName formatting are verified directly.
 */

#include "util/types.h"

namespace duetos::subsystems::win32
{

inline void DirNotifyCopyRelName(const char* src, u32 src_len, char* out, u32 out_cap)
{
    if (out == nullptr || out_cap == 0)
        return;
    const u32 copy_len = src_len < out_cap - 1 ? src_len : out_cap - 1;
    for (u32 i = 0; i < copy_len; ++i)
        out[i] = (src[i] == '/') ? '\\' : src[i];
    out[copy_len] = '\0';
}

// Match an event's FsWatchVolume against a Win32 directory watch subscription.
// Legacy path-only events (event_backend == 0 / kFsWatchBackendUnknown) always
// match. FAT32 subscriptions match only their exact FAT32 volume index; non-
// FAT32 subscriptions never match FAT32 events.
inline bool Win32DirNotifyVolumeMatches(bool has_fat32_volume, u32 watched_fat32_volume, u32 event_backend,
                                        u32 event_handle, u32 fat32_backend_id)
{
    if (event_backend == 0u)
        return true;
    if (has_fat32_volume)
        return event_backend == fat32_backend_id && event_handle == watched_fat32_volume;
    return event_backend != fat32_backend_id;
}

// Match `event_path` against a subscription rooted at `watch_path`.
// Leading and trailing '/' are normalized on both paths so FAT32 relative watch
// paths ("logs", "/") match FsWatch backend paths ("/logs/new.txt", "/top.txt").
//   - Root watch (normalized `w_len == 0`): matches any non-empty `event_path`
//     (immediate children only when `!subtree`, any depth when `subtree`).
//   - Exact match (`e == w`): matches regardless of `subtree` and emits leaf.
//   - Immediate child of `w`: matches for BOTH `subtree == false` and `true`.
//   - Deeper descendant (depth >= 2 under `w`): matches ONLY when `subtree ==
//     true`, emitting the watched-dir-relative subpath with `'\\'` separators.
//   - Prefix collisions (`watch="logs"`, `event="/logs2/a.txt"`) never match.
inline bool Win32DirNotifyMatchEvent(const char* watch_path, const char* event_path, bool subtree, char* out_rel_name,
                                     u32 out_cap)
{
    if (watch_path == nullptr || event_path == nullptr || watch_path[0] == '\0' || event_path[0] == '\0')
        return false;

    const char* w = watch_path;
    while (*w == '/')
        ++w;
    u32 w_len = 0;
    while (w[w_len] != '\0')
        ++w_len;
    while (w_len > 0 && w[w_len - 1] == '/')
        --w_len;

    const char* e = event_path;
    while (*e == '/')
        ++e;
    u32 e_len = 0;
    while (e[e_len] != '\0')
        ++e_len;
    while (e_len > 0 && e[e_len - 1] == '/')
        --e_len;

    // Root watch ("/" or "///").
    if (w_len == 0)
    {
        if (e_len == 0)
        {
            DirNotifyCopyRelName("", 0, out_rel_name, out_cap);
            return true;
        }
        if (!subtree)
        {
            for (u32 i = 0; i < e_len; ++i)
            {
                if (e[i] == '/')
                    return false;
            }
        }
        DirNotifyCopyRelName(e, e_len, out_rel_name, out_cap);
        return true;
    }

    if (e_len == 0)
        return false;

    // Exact path match (directory itself mutated or legacy self-path event).
    if (w_len == e_len)
    {
        for (u32 i = 0; i < w_len; ++i)
        {
            if (w[i] != e[i])
                return false;
        }
        u32 leaf_start = 0;
        for (u32 i = 0; i < e_len; ++i)
        {
            if (e[i] == '/')
                leaf_start = i + 1;
        }
        DirNotifyCopyRelName(e + leaf_start, e_len - leaf_start, out_rel_name, out_cap);
        return true;
    }

    // Component-bounded descendant under `w`.
    if (e_len <= w_len + 1 || e[w_len] != '/')
        return false;
    for (u32 i = 0; i < w_len; ++i)
    {
        if (w[i] != e[i])
            return false;
    }
    const char* rel = e + w_len + 1;
    const u32 rel_len = e_len - w_len - 1;
    if (rel_len == 0 || rel[0] == '/')
        return false;

    // Non-recursive watches match only immediate children (no '/' inside `rel`).
    if (!subtree)
    {
        for (u32 i = 0; i < rel_len; ++i)
        {
            if (rel[i] == '/')
                return false;
        }
    }

    DirNotifyCopyRelName(rel, rel_len, out_rel_name, out_cap);
    return true;
}

} // namespace duetos::subsystems::win32
