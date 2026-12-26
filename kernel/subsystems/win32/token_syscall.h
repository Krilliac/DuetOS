#pragma once

/*
 * Win32 token-privilege adjustment — SYS_TOKEN_ADJUST.
 *
 * Backs ntdll.NtAdjustPrivilegesToken and (via advapi32 forwarding)
 * AdjustTokenPrivileges. Translates Win32 SE*Privilege LUIDs to the
 * caller's CapSet (kernel/proc/process.h). The userland token
 * surface (NtOpenProcessToken / NtQueryInformationToken) stays a
 * facade — the kernel's CapSet is the actual gate.
 *
 * v0 mappings:
 *   - SeDebugPrivilege       (LUID 20) → kCapDebug
 *   - SeIncBasePriorityPriv. (LUID 14) → kCapSchedPriority
 *   - SeBackupPrivilege      (LUID 17) → a flag, on the token with kCapFsRead
 *   - SeRestorePrivilege     (LUID 18) → a flag, on the token with kCapFsWrite
 *
 * On Windows the last two only let a program past a file's access check for
 * backup and restore; opening files goes on without them. So switching them
 * off or on changes Process::win32_privileges_off and nothing else: ordinary
 * file access stays, nobody is asked for a password, and "on" never gives a
 * file capability that the process does not hold (it reports "not all
 * assigned"). No access check reads the flags. SE_PRIVILEGE_REMOVED is the
 * exception for both: it drops the file capability for good.
 *
 * Privileges with no DuetOS mapping (SeShutdownPrivilege,
 * SeSecurityPrivilege, SeTcbPrivilege, ...) are accepted as a
 * silent no-op — Windows lets a process "enable" a privilege that
 * isn't gated on anything DuetOS observes, so we match that shape.
 *
 * Enabling SeDebug or SeIncreaseBasePriority when the cap isn't already
 * on the token routes through the elevation broker (kernel/security/broker.h) — the
 * UAC-equivalent. The broker prompts for the logged-in user's
 * password (via the deferred-prompt mechanism, since the syscall
 * runs in the PE's task rather than the kbd-reader's), checks the
 * role table, and on a "Yes + correct password" outcome installs a
 * deadline-authoritative lease for the role's configured window.
 * "No" / wrong password / cancelled / role table refused all map
 * to the legacy STATUS_NOT_ALL_ASSIGNED return shape.
 */

#include "util/types.h"

namespace duetos::subsystems::win32
{

/// Returns 0 (all assigned), 1 (not all assigned), -1 (bad request), or
/// kTokenAdjustPrevTooSmall. A call that fails has changed no privilege, has
/// written nothing to PreviousState and has asked the user for nothing: the
/// request and the PreviousState buffer are checked, and the buffer written,
/// before the first change.
///
/// PreviousState (when the pointer is non-null) needs 4 + 12 * count bytes,
/// 52 for disable-all. A smaller capacity is kTokenAdjustPrevTooSmall, which
/// the DLLs report as ERROR_INSUFFICIENT_BUFFER with that size in ReturnLength.
constexpr i64 kTokenAdjustPrevTooSmall = -2;
i64 SysTokenAdjust(u64 disable_all, u64 user_new, u64 user_new_len, u64 user_prev, u64 user_prev_cap);
void TokenAdjustSelfTest();

} // namespace duetos::subsystems::win32
