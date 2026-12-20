#pragma once

#include "util/types.h"

/*
 * Win32 page-protection -> page-access policy (pure, host-testable).
 *
 * The single decision table behind vmap_syscall.cpp Win32ProtToPageFlags.
 * vmap_syscall.cpp turns a Win32PageAccess into mm::kPage* flags; the host
 * test tests/host/test_win32_page_prot.cpp pins the table.
 *
 * x86-64 has no "not readable" PTE bit. A page that must fault on every
 * ring-3 access (PAGE_NOACCESS, or any protection armed with PAGE_GUARD) is
 * therefore `user == false`: the leaf stays Present with an AS-owned frame
 * but drops kPageUser (mm::UserPteFlagsForNoAccess), so a read faults just
 * like a write. The one-shot guard clear (Win32VmapPageGuardClear) re-derives
 * the access with PAGE_GUARD stripped, which gives `user == true` again.
 *
 * Executable protections are refused (`valid == false`): the vmap arena is
 * W^X and executable JIT pages go through Win32JitProtToInitialState.
 *
 * Context: any. No allocation, no locks, no globals.
 */

namespace duetos::subsystems::win32
{

inline constexpr u64 kWin32PageNoAccess = 0x01;
inline constexpr u64 kWin32PageReadOnly = 0x02;
inline constexpr u64 kWin32PageReadWrite = 0x04;
inline constexpr u64 kWin32PageExecute = 0x10;
inline constexpr u64 kWin32PageExecuteRead = 0x20;
inline constexpr u64 kWin32PageExecuteReadWrite = 0x40;
inline constexpr u64 kWin32PageGuard = 0x100;

struct Win32PageAccess
{
    bool valid;    // protection recognised and mappable in the vmap arena
    bool user;     // ring 3 may touch the page at all
    bool writable; // ring 3 may write (implies user)
    bool guard;    // PAGE_GUARD was set (one-shot, cleared by the #PF path)
};

constexpr Win32PageAccess Win32ProtToAccess(u64 prot)
{
    const bool guard = (prot & kWin32PageGuard) != 0;
    const u64 base = prot & ~kWin32PageGuard;
    switch (base)
    {
    case kWin32PageNoAccess:
        return Win32PageAccess{true, false, false, guard};
    case kWin32PageReadOnly:
        return Win32PageAccess{true, !guard, false, guard};
    case kWin32PageReadWrite:
        return Win32PageAccess{true, !guard, !guard, guard};
    default:
        // Executable protections (W^X) and unrecognised combinations.
        return Win32PageAccess{false, false, false, guard};
    }
}

} // namespace duetos::subsystems::win32
