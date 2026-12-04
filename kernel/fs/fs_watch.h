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
} // namespace FsWatchMask

// Sink callback invoked (with no fs_watch locks held) for every
// published filesystem mutation event.
using FsWatchSinkFn = void (*)(const char* path, u32 mask);

// Register a sink callback. Idempotent: registering an already-present
// pointer succeeds without consuming another slot. Returns false if
// `fn` is null or the fixed-capacity sink table is full.
bool FsWatchRegisterSink(FsWatchSinkFn fn);

// Return the number of currently registered sinks.
u32 FsWatchSinkCount();

// Publish a filesystem event to every registered sink. Ignores null
// or empty paths and zero masks. Drops the registry spinlock before
// invoking sinks.
void FsWatchPublish(const char* path, u32 mask);

// Clear all registered sinks. Intended solely for hosted unit tests.
void FsWatchResetForTest();

} // namespace duetos::fs
