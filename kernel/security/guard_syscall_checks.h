#pragma once

#include "security/guard_mitigations.h"
#include "util/types.h"

/*
 * DuetOS Exploit Guard - the decisions behind the native syscall path's CFG and
 * stack-pivot checks (kernel/syscall/syscall.cpp), pure so
 * tests/host/test_guard_syscall_checks.cpp runs the code the kernel runs.
 *
 * Context: any. No allocation, no locks, no globals.
 */

namespace duetos::security
{

/// SYS_THREAD_CREATE extension (see syscall.cpp): kernel32!CreateThread enters the new thread
/// through an in-module trampoline (rdi) and passes the caller's real start routine in r10, with
/// this magic in r8. Same value as K32_THREAD_CREATE_REAL_START_MAGIC in
/// userland/libs/kernel32/kernel32_sync.c.
inline constexpr u64 kThreadCreateRealStartMagic = 0x5448524541445354ULL;

/// Whether a user entry address (thread start, fiber start, APC routine, thread-context RIP)
/// must be refused. `enforce` is the process's spawn-time CFG snapshot, `table` its GuardCF
/// table. An address outside the main image (`!table.Covers`) is not validated (GAP at the call
/// site). `rule_denies(va)` is the Exploit Guard verdict for an address inside the image
/// (true = refuse).
template <typename RuleDenies>
[[nodiscard]] bool UserEntryCfgDenied(bool enforce, const CfgTargetTable& table, u64 va, RuleDenies&& rule_denies)
{
    if (!enforce || !table.Covers(va))
        return false;
    return rule_denies(va);
}

/// SYS_THREAD_CREATE: refuse when the real start routine (r10, announced by the r8 magic) or
/// the entry address itself (rdi) is refused. `entry_denied(va)` is UserEntryCfgDenied bound to
/// the process.
template <typename EntryDenied>
[[nodiscard]] bool ThreadCreateCfgDenied(u64 rdi, u64 r10, u64 r8, EntryDenied&& entry_denied)
{
    if (r8 == kThreadCreateRealStartMagic && entry_denied(r10))
        return true;
    return entry_denied(rdi);
}

/// The stack set a process's native syscalls may run on.
struct SyscallStackSet
{
    u64 arena_base = 0; // Win32 thread-stack arena [arena_base, arena_limit); empty when limit <= base
    u64 arena_limit = 0;
    u64 main_guard_lo = 0; // main-thread reservation [main_guard_lo, main_top), guard region included
    u64 main_top = 0;
};

/// The bounds the user RSP at syscall entry is checked against: the thread arena when RSP lies
/// in it, else the main-thread reservation. The main window starts at the guard region, so a
/// stack-overflow handler running in the guard pages is not a pivot.
[[nodiscard]] constexpr ThreadStackBounds SyscallPivotBounds(const SyscallStackSet& set, u64 user_rsp) noexcept
{
    const bool in_arena = set.arena_limit > set.arena_base && user_rsp >= set.arena_base && user_rsp < set.arena_limit;
    return in_arena ? ThreadStackBounds{set.arena_base, set.arena_limit, 0, false}
                    : ThreadStackBounds{set.main_guard_lo, set.main_top, 0, false};
}

} // namespace duetos::security
