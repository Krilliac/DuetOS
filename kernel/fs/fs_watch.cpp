/*
 * DuetOS — kernel-owned filesystem change notification pub/sub.
 *
 * Companion to `fs/fs_watch.h`. Keeps a fixed-capacity static sink table
 * guarded by a `constinit sync::SpinLock` so early-boot registration
 * requires zero heap allocation, and snapshots the sink list before
 * fan-out so sink locks never nest under `g_fs_watch_lock`.
 */

#include "fs/fs_watch.h"

#include "sync/spinlock.h"

namespace duetos::fs
{

namespace
{

constinit sync::SpinLock g_fs_watch_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

FsWatchSinkFn g_fs_watch_sinks[kFsWatchMaxSinks] = {};
u32 g_fs_watch_count = 0;
FsWatchVolumeSinkFn g_fs_watch_volume_sinks[kFsWatchMaxSinks] = {};
u32 g_fs_watch_volume_count = 0;
u32 g_fs_watch_cookie = 0;

} // namespace

bool FsWatchRegisterSink(FsWatchSinkFn fn)
{
    if (fn == nullptr)
        return false;
    sync::SpinLockGuard guard(g_fs_watch_lock);
    for (u32 i = 0; i < g_fs_watch_count; ++i)
    {
        if (g_fs_watch_sinks[i] == fn)
            return true;
    }
    if (g_fs_watch_count >= kFsWatchMaxSinks)
        return false;
    g_fs_watch_sinks[g_fs_watch_count++] = fn;
    return true;
}

bool FsWatchRegisterVolumeSink(FsWatchVolumeSinkFn fn)
{
    if (fn == nullptr)
        return false;
    sync::SpinLockGuard guard(g_fs_watch_lock);
    for (u32 i = 0; i < g_fs_watch_volume_count; ++i)
    {
        if (g_fs_watch_volume_sinks[i] == fn)
            return true;
    }
    if (g_fs_watch_volume_count >= kFsWatchMaxSinks)
        return false;
    g_fs_watch_volume_sinks[g_fs_watch_volume_count++] = fn;
    return true;
}

u32 FsWatchSinkCount()
{
    sync::SpinLockGuard guard(g_fs_watch_lock);
    return g_fs_watch_count + g_fs_watch_volume_count;
}

void FsWatchPublishOnVolume(FsWatchVolume volume, const char* path, u32 mask)
{
    if (path == nullptr || path[0] == '\0' || mask == 0)
        return;

    FsWatchSinkFn snapshot[kFsWatchMaxSinks] = {};
    FsWatchVolumeSinkFn volume_snapshot[kFsWatchMaxSinks] = {};
    u32 count = 0;
    u32 volume_count = 0;
    {
        sync::SpinLockGuard guard(g_fs_watch_lock);
        count = g_fs_watch_count;
        for (u32 i = 0; i < count; ++i)
            snapshot[i] = g_fs_watch_sinks[i];
        volume_count = g_fs_watch_volume_count;
        for (u32 i = 0; i < volume_count; ++i)
            volume_snapshot[i] = g_fs_watch_volume_sinks[i];
    }

    for (u32 i = 0; i < count; ++i)
        snapshot[i](path, mask);
    for (u32 i = 0; i < volume_count; ++i)
        volume_snapshot[i](volume, path, mask);
}

u32 FsWatchNewCookie()
{
    // Starts at 1; skips 0 on wrap because 0 means "no cookie".
    u32 c = __atomic_add_fetch(&g_fs_watch_cookie, 1u, __ATOMIC_RELAXED);
    while (c == 0)
        c = __atomic_add_fetch(&g_fs_watch_cookie, 1u, __ATOMIC_RELAXED);
    return c;
}

void FsWatchPublishRename(FsWatchVolume volume, const char* src, const char* dst)
{
    volume.cookie = FsWatchNewCookie();
    FsWatchPublishOnVolume(volume, src, FsWatchMask::kMovedFrom);
    FsWatchPublishOnVolume(volume, dst, FsWatchMask::kMovedTo);
}

void FsWatchPublish(const char* path, u32 mask)
{
    FsWatchPublishOnVolume(FsWatchVolume{kFsWatchBackendUnknown, 0}, path, mask);
}

void FsWatchResetForTest()
{
    sync::SpinLockGuard guard(g_fs_watch_lock);
    for (u32 i = 0; i < kFsWatchMaxSinks; ++i)
    {
        g_fs_watch_sinks[i] = nullptr;
        g_fs_watch_volume_sinks[i] = nullptr;
    }
    g_fs_watch_count = 0;
    g_fs_watch_volume_count = 0;
}

} // namespace duetos::fs
