#pragma once

/*
 * DuetOS - fanotify_init / fanotify_mark argument validation.
 *
 * The v0 fanotify engine is notification-only: it never holds an access
 * decision for a reader, so it must not ACCEPT the request shapes that
 * promise one. Linux fails them with EINVAL, and so does DuetOS:
 *   - fanotify_init: a notification class other than FAN_CLASS_NOTIF
 *     (FAN_CLASS_CONTENT / FAN_CLASS_PRE_CONTENT are the permission-event
 *     classes; the two bits together are not a valid class at all).
 *   - fanotify_mark: any permission event bit in the mask
 *     (FAN_OPEN_PERM, FAN_ACCESS_PERM, FAN_OPEN_EXEC_PERM). A caller that
 *     got success would believe every open is gated on its verdict when
 *     the access is never held, a silently-open fail-open gate.
 *
 * Pure functions, no kernel state: unit-tested on the host.
 */

#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

// fanotify_init(2) notification-class bits (FAN_CLASS_*).
constexpr u64 kFanClassMask = 0xC;
constexpr u64 kFanClassNotif = 0x0;

// fanotify permission event bits (FAN_*_PERM).
constexpr u64 kFanOpenPerm = 0x00010000;
constexpr u64 kFanAccessPerm = 0x00020000;
constexpr u64 kFanOpenExecPerm = 0x00040000;
constexpr u64 kFanPermMask = kFanOpenPerm | kFanAccessPerm | kFanOpenExecPerm;

constexpr bool FanotifyInitClassSupported(u64 flags)
{
    return (flags & kFanClassMask) == kFanClassNotif;
}

constexpr bool FanotifyMarkMaskSupported(u64 mask)
{
    return (mask & kFanPermMask) == 0;
}

} // namespace duetos::subsystems::linux::internal
