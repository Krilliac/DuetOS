// Hosted test for kernel/subsystems/win32/win32_page_prot.h -- the Win32
// protection -> page-access policy behind vmap_syscall.cpp
// Win32ProtToPageFlags. PAGE_NOACCESS and every PAGE_GUARD combination must
// deny ring 3 ALL access (user == false), so a read faults like a write.

#include "host_test_helper.h"
#include "subsystems/win32/win32_page_prot.h"

#include <cstdint>

using duetos::subsystems::win32::kWin32PageExecute;
using duetos::subsystems::win32::kWin32PageExecuteRead;
using duetos::subsystems::win32::kWin32PageExecuteReadWrite;
using duetos::subsystems::win32::kWin32PageGuard;
using duetos::subsystems::win32::kWin32PageNoAccess;
using duetos::subsystems::win32::kWin32PageReadOnly;
using duetos::subsystems::win32::kWin32PageReadWrite;
using duetos::subsystems::win32::Win32PageAccess;
using duetos::subsystems::win32::Win32ProtToAccess;

namespace
{

// The pre-fix vmap_syscall.cpp Win32ProtToPageFlags, transliterated: every
// accepted protection was mapped Present|User, and PAGE_NOACCESS / guard only
// dropped Writable. Documents that ring-3 reads of those pages never faulted.
bool legacy_user_accessible(uint64_t prot)
{
    const uint64_t base = prot & ~kWin32PageGuard;
    return base == kWin32PageNoAccess || base == kWin32PageReadOnly || base == kWin32PageReadWrite;
}

void plain_protections()
{
    const Win32PageAccess na = Win32ProtToAccess(kWin32PageNoAccess);
    EXPECT_TRUE(na.valid);
    EXPECT_FALSE(na.user);
    EXPECT_FALSE(na.writable);
    EXPECT_FALSE(na.guard);
    EXPECT_TRUE(legacy_user_accessible(kWin32PageNoAccess)); // the bug before the fix

    const Win32PageAccess ro = Win32ProtToAccess(kWin32PageReadOnly);
    EXPECT_TRUE(ro.valid);
    EXPECT_TRUE(ro.user);
    EXPECT_FALSE(ro.writable);
    EXPECT_FALSE(ro.guard);

    const Win32PageAccess rw = Win32ProtToAccess(kWin32PageReadWrite);
    EXPECT_TRUE(rw.valid);
    EXPECT_TRUE(rw.user);
    EXPECT_TRUE(rw.writable);
    EXPECT_FALSE(rw.guard);
}

void guard_protections()
{
    const uint64_t bases[] = {kWin32PageNoAccess, kWin32PageReadOnly, kWin32PageReadWrite};
    for (uint64_t base : bases)
    {
        const Win32PageAccess g = Win32ProtToAccess(base | kWin32PageGuard);
        EXPECT_TRUE(g.valid);
        EXPECT_TRUE(g.guard);
        EXPECT_FALSE(g.user); // an armed guard faults on a READ too
        EXPECT_FALSE(g.writable);
        EXPECT_TRUE(legacy_user_accessible(base | kWin32PageGuard)); // the bug before the fix
    }
    // The one-shot clear re-derives the access with PAGE_GUARD stripped:
    // RO / RW come back user-accessible, NOACCESS stays denied.
    EXPECT_TRUE(Win32ProtToAccess(kWin32PageReadOnly).user);
    EXPECT_TRUE(Win32ProtToAccess(kWin32PageReadWrite).writable);
    EXPECT_FALSE(Win32ProtToAccess(kWin32PageNoAccess).user);
}

void executable_and_unknown_rejected()
{
    const uint64_t rejected[] = {kWin32PageExecute,
                                 kWin32PageExecuteRead,
                                 kWin32PageExecuteReadWrite,
                                 kWin32PageExecute | kWin32PageGuard,
                                 kWin32PageExecuteRead | kWin32PageGuard,
                                 kWin32PageExecuteReadWrite | kWin32PageGuard,
                                 0x00,  // no protection
                                 0x08,  // PAGE_WRITECOPY
                                 0x80,  // PAGE_EXECUTE_WRITECOPY
                                 0x06,  // two base bits
                                 0x200, // PAGE_NOCACHE alone
                                 kWin32PageGuard};
    for (uint64_t prot : rejected)
    {
        const Win32PageAccess a = Win32ProtToAccess(prot);
        EXPECT_FALSE(a.valid);
        EXPECT_FALSE(a.user);
        EXPECT_FALSE(a.writable);
    }
}

// Exhaustive over the low 12 bits: the table's invariants hold for every
// input, not only the named constants.
void invariants_exhaustive()
{
    unsigned valid_count = 0;
    for (uint64_t prot = 0; prot < 0x1000; ++prot)
    {
        const Win32PageAccess a = Win32ProtToAccess(prot);
        EXPECT_TRUE(!a.writable || a.user); // writable implies user
        EXPECT_TRUE(!a.user || a.valid);    // only valid protections grant access
        EXPECT_TRUE(!(a.guard && a.user));  // an armed guard never grants access
        EXPECT_EQ(a.guard, (prot & kWin32PageGuard) != 0);
        if (a.valid)
            ++valid_count;
    }
    // NOACCESS / READONLY / READWRITE, each with and without PAGE_GUARD.
    EXPECT_EQ(valid_count, 6u);
}

} // namespace

int main()
{
    plain_protections();
    guard_protections();
    executable_and_unknown_rejected();
    invariants_exhaustive();
    return duetos_host_test::finish_main("win32_page_prot");
}
