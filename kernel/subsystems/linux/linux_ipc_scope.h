#pragma once

#include "ipc/named_kobject_policy.h"
#include "util/types.h"

/*
 * DuetOS - Linux SysV / POSIX IPC namespace scoping (pure policy).
 *
 * Every Linux process runs as uid 0, so Linux's uid/mode checks can never
 * separate tenants. The isolation unit is the kernel's spawn-tree
 * ResourceDomain (a process-identity fallback when a process has none),
 * exactly like Win32 named kobjects (ipc/named_kobject_policy.h):
 *   - key / name lookup and duplicate detection see only same-scope objects;
 *   - same scope == owner class (root semantics, mode not consulted);
 *   - another scope is Hidden (reported like a missing id) unless the caller
 *     holds kCapDebug, and then the object's other-class mode bits decide;
 *   - one scope may own at most kLinuxIpcPerScopeObjectCap slots per family.
 * No locks, no Process access: host-testable.
 */

namespace duetos::core
{
struct Process;
}

namespace duetos::subsystems::linux::internal
{

inline constexpr u32 kLinuxIpcWantRead = 04;
inline constexpr u32 kLinuxIpcWantWrite = 02;
// IPC_SET: widening the other-class bits would turn a cross-scope kCapDebug
// holder into a full reader/writer (chmod 0666, then attach/send/receive), so
// no other-class mode can ever satisfy it. Bit 010 is never set in the
// 07-masked mode: another scope is Denied even with kCapDebug.
inline constexpr u32 kLinuxIpcWantSet = 010;

// Each IPC family has an 8-slot global pool; one scope may hold half of it so
// per-scope names cannot be used to exhaust the pool for every other domain.
// GAP: two cooperating scopes (two separately launched apps, or processes on
// the process-identity fallback scope) can still fill a family's pool between
// them; needs larger pools or a per-user quota - Roadmap.
inline constexpr u32 kLinuxIpcPerScopeObjectCap = 4;

enum class LinuxIpcAccess : u8
{
    Allowed = 0, // same scope (owner class), or kCapDebug + 'other' mode bits
    Hidden = 1,  // another scope, no kCapDebug: report exactly like a missing id
    Denied = 2,  // another scope, kCapDebug held, mode bits refuse: -EACCES
};

inline constexpr bool LinuxIpcKeyVisible(const ipc::NamedKObjectScope& object_scope,
                                         const ipc::NamedKObjectScope& requester_scope)
{
    return !object_scope.is_global && !requester_scope.is_global && object_scope == requester_scope;
}

// `want` is the requested access in 'other' bits (read 04, write 02). want == 0
// is the destroy rule (IPC_RMID): the mode bits are moot, and the ctl handlers
// pass kCapServiceControl (not kCapDebug) as `requester_has_debug` for it, so
// another scope's object is Hidden to a caller without kCapServiceControl.
// kLinuxIpcWantSet (IPC_SET) is refused across scopes even with kCapDebug;
// semaphore SETVAL needs the write bit.
inline constexpr LinuxIpcAccess LinuxIpcCheckAccess(const ipc::NamedKObjectScope& object_scope, u32 mode,
                                                    const ipc::NamedKObjectScope& requester_scope,
                                                    bool requester_has_debug, u32 want)
{
    if (LinuxIpcKeyVisible(object_scope, requester_scope))
        return LinuxIpcAccess::Allowed;
    if (!requester_has_debug)
        return LinuxIpcAccess::Hidden;
    return ((mode & 07u) & want) == want ? LinuxIpcAccess::Allowed : LinuxIpcAccess::Denied;
}

// Errno for a refused check: -EINVAL (same as a missing/stale id) or -EACCES.
inline constexpr i64 LinuxIpcAccessErrno(LinuxIpcAccess access)
{
    return access == LinuxIpcAccess::Allowed ? 0 : (access == LinuxIpcAccess::Hidden ? -22 : -13);
}

inline constexpr bool LinuxIpcScopeHasRoom(u32 live_objects_in_scope)
{
    return live_objects_in_scope < kLinuxIpcPerScopeObjectCap;
}

/// Kernel adapter (defined in sysv_ipc.cpp, external linkage): the caller's
/// ResourceDomain scope, or a process-identity fallback scope when it has no
/// valid domain. The domain is immutable after publication, so the read needs
/// no lock.
ipc::NamedKObjectScope LinuxIpcRequesterScope(const core::Process* process);

} // namespace duetos::subsystems::linux::internal
