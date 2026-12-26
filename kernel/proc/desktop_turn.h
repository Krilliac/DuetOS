#pragma once

#include "util/types.h"

/*
 * DuetOS - whose programs are on the desktop, and ending them at a user switch.
 *
 * A turn at the desktop is the time from one person taking it until it goes to
 * nobody (LOG OUT) or to another account. Every program that the turn launches
 * carries its number (Process::desktop_turn), and so do that program's
 * children. When the turn is over the "desktop-turn" worker sends each of them
 * a close request (WM_CLOSE to its top-level windows, as the close button
 * does) and kills after kDesktopCloseGraceNs what is still there.
 *
 * What ends a turn (security/auth.h, AuthSetDesktopEndHook):
 *   - LOG OUT in a menu or Settings (core/desktop_logout.h), shell `logout` on
 *     the console's own line;
 *   - another account signs in at the local console (the gate, `su`, `login`);
 *   - the account is deleted, or the account store is replaced.
 * A lock does not, whatever ends the session behind it: the programs are there
 * when the same account comes back. COM1 and drsh logins do not either.
 *
 * Turn 0 is "nobody's": programs of the boot, system services, programs
 * started on a COM1 or drsh line. They are never ended here. Boot counts as
 * turn 0 until DesktopTurnOpen (the login step of the boot).
 *
 * A launcher reads the number BEFORE the account's name and before it loads
 * the program; the scheduler refuses the first task of a program whose turn is
 * over by then (ProcessRunPublicationGateAtSchedulerPublication, under
 * g_sched_lock). So whatever is not refused is in the list that the worker
 * reads after the switch, and nothing is added to it later.
 *
 * The write grants' own epoch (proc/path_grants.h) stays the barrier for the
 * time until the last program is gone.
 */

namespace duetos::core
{

struct Process;

/// How long a program may take to close after it was asked to.
inline constexpr u64 kDesktopCloseGraceNs = 5'000'000'000ull;

namespace desktop_turn_detail
{
inline constinit u64 g_turn = 0; // atomic
} // namespace desktop_turn_detail

/// The current turn; 0 until the boot reached the login step. Any context.
inline u64 DesktopTurnNow()
{
    return __atomic_load_n(&desktop_turn_detail::g_turn, __ATOMIC_ACQUIRE);
}

/// The boot is over and people may use the desktop. No-op when called again.
inline void DesktopTurnOpen()
{
    u64 none = 0;
    (void)__atomic_compare_exchange_n(&desktop_turn_detail::g_turn, &none, 1, false, __ATOMIC_ACQ_REL,
                                      __ATOMIC_ACQUIRE);
}

/// End `turn` if it is the current one. auth.cpp calls this under its lock and
/// then wakes the worker; nobody else does.
inline bool DesktopTurnEnd(u64 turn)
{
    return turn != 0 && __atomic_compare_exchange_n(&desktop_turn_detail::g_turn, &turn, turn + 1, false,
                                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

/// A program that carries `turn` is to be ended.
inline bool DesktopTurnStale(u64 turn)
{
    return turn != 0 && turn != DesktopTurnNow();
}

/// SpawnPrepareCallback for launches without a UserLaunchContext; `turn`
/// points at the number (u64) that the launcher read. 0 changes nothing.
bool DesktopTurnPrepareChild(Process* child, void* turn);

/// Programs of the current turn, children included. Any lock below the
/// scheduler's may be held (the menus call it under the compositor lock).
u32 DesktopTurnProgramCount();

/// One round of the worker at time `now_ns`: ask, or kill. True while a
/// program is still in its grace time. Task context, no lock held.
bool DesktopTurnPass(u64 now_ns);

/// Boot, once the scheduler runs: start the worker and register it with auth.
void DesktopTurnWorkerStart();

} // namespace duetos::core
