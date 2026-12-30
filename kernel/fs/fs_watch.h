#pragma once

/*
 * DuetOS — kernel-owned filesystem change notification pub/sub.
 *
 * Isolates core filesystem mutation paths (`kernel/fs/`) from
 * personality subsystems (`kernel/subsystems/linux/` and
 * `kernel/subsystems/win32/`), enforcing Subsystem Isolation Rule 5:
 *   - FS mutation sites publish canonical `FsWatchMask` events via
 *     `FsWatchPublish()` without knowing which subsystems are active.
 *   - Each personality subsystem registers its own sink callback once
 *     during boot bring-up (`FsWatchRegisterSink()`), translating
 *     `FsWatchMask` bits into its ABI-native representation (Linux
 *     `IN_*` / `FAN_*` or Win32 `FILE_NOTIFY_CHANGE_*` / `FILE_ACTION_*`).
 *
 * Locking contract:
 *   - The sink registry is a fixed-capacity static array guarded by a
 *     `constinit sync::SpinLock` (zero heap allocation, early-boot safe).
 *   - `FsWatchPublish()` copies the active sink pointers onto the stack
 *     under the registry spinlock and releases the spinlock BEFORE
 *     invoking any sink callback, so subsystem locks never nest under
 *     the watch-registry lock and re-entrant registration/publishing is
 *     deadlock-free.
 *
 * Volume identity:
 *   - Event paths are backend paths (`VfsBackendTarget::backend_path`):
 *     the full RamVol path, or a path relative to its volume for FAT32,
 *     DuetFS, NTFS, ... So "/x" alone does not say which volume changed.
 *     `FsWatchPublishOnVolume()` carries the volume (`FsWatchVolume`) with
 *     the path, and volume-aware sinks (`FsWatchRegisterVolumeSink()`) use
 *     it to keep a watch on one volume from seeing another volume's
 *     events. Path-only sinks keep receiving every event unchanged.
 *   - `FsWatchPublish()` is the legacy path-only entry point; its events
 *     carry `kFsWatchBackendUnknown`.
 */

#include "util/types.h"

namespace duetos::fs
{

// Maximum number of concurrent filesystem-watch sinks. Fixed-capacity
// static storage avoids heap allocation during early boot.
constexpr u32 kFsWatchMaxSinks = 8;

// Canonical kernel-owned filesystem change event mask bits.
// Subsystems translate these explicitly into their own ABI masks.
namespace FsWatchMask
{
constexpr u32 kCreate = 1u << 0;
constexpr u32 kModify = 1u << 1;
constexpr u32 kDelete = 1u << 2;
constexpr u32 kMovedFrom = 1u << 3;
constexpr u32 kMovedTo = 1u << 4;
constexpr u32 kAttrib = 1u << 5;
constexpr u32 kIsDir = 1u << 6;
// The last descriptor of a file opened for writing is closed.
constexpr u32 kCloseWrite = 1u << 7;
} // namespace FsWatchMask

// Volume an event happened on. `backend` is the numeric value of the
// event's `fs::VfsBackend` (u32 here so this header stays free of vfs.h);
// `handle` follows `VfsBackendTarget::handle` (FAT32 volume index,
// DuetFS / ext4 / NTFS block handle, 0 for RamVol).
struct FsWatchVolume
{
    u32 backend;
    u32 handle;
    // Rename pairing cookie: the same non-zero value on the MovedFrom and
    // MovedTo events of one rename (`FsWatchNewCookie()`), 0 for every other
    // event. It rides with the volume so existing sink signatures stay put;
    // it is not part of a watch's volume identity and sinks must not
    // compare it when matching volumes.
    u32 cookie = 0;
};

// `FsWatchVolume::backend` of events published without a volume
// (`FsWatchPublish`). Equals `VfsBackend::Invalid`.
constexpr u32 kFsWatchBackendUnknown = 0;

// Sink callback invoked (with no fs_watch locks held) for every
// published filesystem mutation event.
using FsWatchSinkFn = void (*)(const char* path, u32 mask);

// Volume-aware sink callback: same contract as `FsWatchSinkFn`, plus
// the event's volume (`kFsWatchBackendUnknown` for legacy publishers).
using FsWatchVolumeSinkFn = void (*)(FsWatchVolume volume, const char* path, u32 mask);

// Register a sink callback. Idempotent: registering an already-present
// pointer succeeds without consuming another slot. Returns false if
// `fn` is null or the fixed-capacity sink table is full.
bool FsWatchRegisterSink(FsWatchSinkFn fn);

// Register a volume-aware sink. Same idempotence and capacity rules as
// `FsWatchRegisterSink` (its own table of `kFsWatchMaxSinks` slots).
bool FsWatchRegisterVolumeSink(FsWatchVolumeSinkFn fn);

// Return the number of currently registered sinks (path-only plus
// volume-aware).
u32 FsWatchSinkCount();

// Publish a filesystem event to every registered sink. Ignores null
// or empty paths and zero masks. Drops the registry spinlock before
// invoking sinks.
void FsWatchPublish(const char* path, u32 mask);

// Allocate a rename cookie: non-zero, unique among the last 2^32 - 1 calls.
// Lock-free (atomic counter), safe from any context.
u32 FsWatchNewCookie();

// Publish a rename as a MovedFrom(src) / MovedTo(dst) pair that carries one
// shared cookie, so consumers (inotify IN_MOVED_FROM/TO) can pair the halves.
// `src` and `dst` are backend paths on `volume`.
void FsWatchPublishRename(FsWatchVolume volume, const char* src, const char* dst);

// Publish an event that happened on `volume`. Path-only sinks get
// `(path, mask)`; volume-aware sinks also get `volume`. Same null /
// empty / zero-mask filtering and lock discipline as `FsWatchPublish`.
void FsWatchPublishOnVolume(FsWatchVolume volume, const char* path, u32 mask);

// Clear all registered sinks. Intended solely for hosted unit tests.
void FsWatchResetForTest();

} // namespace duetos::fs
