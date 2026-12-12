#pragma once

#include "util/types.h"

/*
 * DuetOS - KPTI page-table roots (pure, host-testable).
 *
 * With KPTI active every address space owns an 8 KiB-aligned pair of PML4
 * pages:
 *
 *   kernel root (even page)  - the full PML4 the kernel runs on.
 *   user root   (+4 KiB)     - loaded only while CPL3 code runs.
 *
 * The user root mirrors PML4[0..255] (the user half) from the kernel root,
 * keeps PML4[256..510] empty, and points PML4[511] at one shared trampoline
 * PDPT that maps only the entry set: `.entry.text`, the `.kpti_entry_data`
 * section (IDT, BSP GDT/TSS/IST stacks, KPTI flags) and every CPU's entry
 * area / GDT-TSS page / IST stacks, with 4 KiB supervisor PTEs.
 *
 * CR3 encoding (Linux-compatible):
 *   bit 12  - set iff the user root is live (both roots differ only here).
 *   bit 11  - the user PCID (0x800) when CR4.PCIDE is on; the kernel PCID
 *             is 0, so every pre-existing kernel CR3 write stays valid.
 *   bit 63  - NOFLUSH on a PCID switch.
 *
 * Everything here is a pure function over page-table memory reached through
 * caller-supplied callables, so the kernel (direct map) and the host test
 * (simulated physical memory) run the same code.
 *
 * Context: any. No locks; callers serialise writers of a given AS (the AS
 * lock) and of the trampoline tree (single-threaded boot / AP bring-up).
 */

namespace duetos::mm::kpti
{

inline constexpr u64 kEntriesPerTable = 512;
inline constexpr u64 kKernelHalfFirst = 256;
inline constexpr u64 kTrampPml4Index = 511;
inline constexpr u64 kUserRootOffset = 512; // u64 entries: user root = kernel root + 4 KiB

inline constexpr u64 kPtePresent = 1ULL << 0;
inline constexpr u64 kPteWritable = 1ULL << 1;
inline constexpr u64 kPteUser = 1ULL << 2;
inline constexpr u64 kPteAccessed = 1ULL << 5;
inline constexpr u64 kPteHuge = 1ULL << 7;
inline constexpr u64 kPteGlobal = 1ULL << 8;
inline constexpr u64 kPteNx = 1ULL << 63;
inline constexpr u64 kPteAddrMask = 0x000FFFFFFFFFF000ULL;

inline constexpr u64 kCr3UserRootBit = 1ULL << 12;
inline constexpr u64 kCr3UserPcid = 1ULL << 11;
inline constexpr u64 kCr3NoFlush = 1ULL << 63;
inline constexpr u64 kRootPairAlign = 8192;

/// Kernel-root CR3 -> user-root CR3. `pcid` = CR4.PCIDE is on; `flush` =
/// the user PCID's translations must be dropped (no NOFLUSH bit).
constexpr u64 UserCr3(u64 kernel_cr3, bool pcid, bool flush)
{
    u64 v = (kernel_cr3 & ~kCr3NoFlush) | kCr3UserRootBit;
    if (pcid)
    {
        v |= kCr3UserPcid;
        if (!flush)
        {
            v |= kCr3NoFlush;
        }
    }
    return v;
}

/// User-root CR3 -> kernel-root CR3 (what every entry stub computes). The
/// kernel PCID's translations survive the switch when PCID is on.
constexpr u64 KernelCr3FromUser(u64 user_cr3)
{
    const bool pcid = (user_cr3 & kCr3UserPcid) != 0;
    u64 v = user_cr3 & ~(kCr3UserRootBit | kCr3UserPcid | kCr3NoFlush);
    if (pcid)
    {
        v |= kCr3NoFlush;
    }
    return v;
}

/// True iff `cr3` names a user root.
constexpr bool Cr3IsUserRoot(u64 cr3)
{
    return (cr3 & kCr3UserRootBit) != 0;
}

/// Index of the PML4 slot that maps `va`.
constexpr u64 Pml4Index(u64 va)
{
    return (va >> 39) & 0x1FF;
}

/// The user root that pairs with `kernel_pml4`.
inline u64* UserRootOf(u64* kernel_pml4)
{
    return kernel_pml4 + kUserRootOffset;
}
inline const u64* UserRootOf(const u64* kernel_pml4)
{
    return kernel_pml4 + kUserRootOffset;
}

/// Fill the user root from its kernel root: mirror the user half, clear
/// the kernel half, and hang the shared trampoline PDPT off PML4[511].
inline void BuildUserRoot(u64* kernel_pml4, u64 tramp_pml4e)
{
    u64* user = UserRootOf(kernel_pml4);
    for (u64 i = 0; i < kKernelHalfFirst; ++i)
    {
        user[i] = kernel_pml4[i];
    }
    for (u64 i = kKernelHalfFirst; i < kTrampPml4Index; ++i)
    {
        user[i] = 0;
    }
    user[kTrampPml4Index] = tramp_pml4e;
}

/// The single writer for a user-half PML4 entry. With KPTI on the paired
/// user root gets the identical value, so both roots always agree on the
/// user half (lower-level tables are shared by pointer).
inline void SetUserHalfPml4e(u64* kernel_pml4, u64 index, u64 value, bool kpti)
{
    kernel_pml4[index] = value;
    if (kpti)
    {
        UserRootOf(kernel_pml4)[index] = value;
    }
}

/// Map one 4 KiB page at kernel VA `va` (PML4[511]) in the trampoline tree
/// rooted at `pdpt`. `alloc_table()` returns the physical address of a
/// zeroed table page or 0; `to_virt(phys)` returns a u64* to a table page.
/// Intermediate entries are P|RW (no U, no NX: the leaf decides). Returns
/// false on allocation failure, on a huge intermediate entry, or when the
/// page is already mapped to a different frame.
template <class AllocTable, class ToVirt>
bool TrampMapPage(u64* pdpt, u64 va, u64 phys, u64 leaf_flags, AllocTable&& alloc_table, ToVirt&& to_virt)
{
    if (Pml4Index(va) != kTrampPml4Index || (va & 0xFFF) != 0 || (phys & 0xFFF) != 0)
    {
        return false;
    }
    u64* table = pdpt;
    const u64 shifts[2] = {30, 21};
    for (u64 level = 0; level < 2; ++level)
    {
        u64& e = table[(va >> shifts[level]) & 0x1FF];
        if ((e & kPtePresent) == 0)
        {
            const u64 fresh = alloc_table();
            if (fresh == 0)
            {
                return false;
            }
            e = fresh | kPtePresent | kPteWritable;
        }
        else if ((e & kPteHuge) != 0)
        {
            return false;
        }
        table = to_virt(e & kPteAddrMask);
    }
    u64& leaf = table[(va >> 12) & 0x1FF];
    const u64 want = (phys & kPteAddrMask) | kPtePresent | (leaf_flags & ~(kPteUser | kPteGlobal | kPteHuge));
    if ((leaf & kPtePresent) != 0 && (leaf & kPteAddrMask) != (phys & kPteAddrMask))
    {
        return false;
    }
    leaf = want;
    return true;
}

/// Remove one page from the trampoline tree (tables are kept). No-op if
/// the page is not mapped.
template <class ToVirt> void TrampUnmapPage(u64* pdpt, u64 va, ToVirt&& to_virt)
{
    u64* table = pdpt;
    const u64 shifts[2] = {30, 21};
    for (u64 level = 0; level < 2; ++level)
    {
        const u64 e = table[(va >> shifts[level]) & 0x1FF];
        if ((e & kPtePresent) == 0 || (e & kPteHuge) != 0)
        {
            return;
        }
        table = to_virt(e & kPteAddrMask);
    }
    table[(va >> 12) & 0x1FF] = 0;
}

/// Probe page walk: does `pml4` translate `va` (4 KiB, 2 MiB or 1 GiB leaf)?
template <class ToVirt> bool RootMapsVa(const u64* pml4, u64 va, ToVirt&& to_virt)
{
    const u64* table = pml4;
    const u64 shifts[4] = {39, 30, 21, 12};
    for (u64 level = 0; level < 4; ++level)
    {
        const u64 e = table[(va >> shifts[level]) & 0x1FF];
        if ((e & kPtePresent) == 0)
        {
            return false;
        }
        if (level == 3 || (level > 0 && (e & kPteHuge) != 0))
        {
            return true;
        }
        table = to_virt(e & kPteAddrMask);
    }
    return false;
}

enum class UserRootFault : u32
{
    kNone = 0,
    kUserHalfMismatch = 1,  // user root PML4[i<256] differs from the kernel root
    kKernelHalfPresent = 2, // user root PML4[256..510] present
    kTrampMismatch = 3,     // user root PML4[511] is not the shared trampoline entry
    kHugeLeaf = 4,          // trampoline tree holds a 2 MiB / 1 GiB leaf
    kUserLeaf = 5,          // trampoline leaf is user-accessible or global
    kOutsideEntrySet = 6,   // trampoline leaf maps a VA outside the entry set
};

struct UserRootReport
{
    UserRootFault fault;
    u64 index_or_va; // PML4 index or offending VA
    u64 leaves;      // trampoline 4 KiB leaves walked
};

/// Walk the user root paired with `kernel_pml4` and check every invariant:
/// identical user half (ignoring the hardware-set Accessed bit), empty kernel half, PML4[511] == `tramp_pml4e`, and
/// every trampoline leaf a supervisor, non-global 4 KiB page whose VA
/// satisfies `is_entry_va(va)`.
template <class ToVirt, class IsEntryVa>
UserRootReport ValidateUserRoot(const u64* kernel_pml4, u64 tramp_pml4e, ToVirt&& to_virt, IsEntryVa&& is_entry_va)
{
    const u64* user = UserRootOf(kernel_pml4);
    for (u64 i = 0; i < kKernelHalfFirst; ++i)
    {
        // The CPU sets Accessed independently in each root's copy of an
        // entry while walking it; every other bit must match.
        if (((user[i] ^ kernel_pml4[i]) & ~kPteAccessed) != 0)
        {
            return {UserRootFault::kUserHalfMismatch, i, 0};
        }
    }
    for (u64 i = kKernelHalfFirst; i < kTrampPml4Index; ++i)
    {
        if ((user[i] & kPtePresent) != 0)
        {
            return {UserRootFault::kKernelHalfPresent, i, 0};
        }
    }
    if (((user[kTrampPml4Index] ^ tramp_pml4e) & ~kPteAccessed) != 0)
    {
        return {UserRootFault::kTrampMismatch, kTrampPml4Index, 0};
    }
    u64 leaves = 0;
    const u64* pdpt = to_virt(tramp_pml4e & kPteAddrMask);
    for (u64 i3 = 0; i3 < kEntriesPerTable; ++i3)
    {
        const u64 e3 = pdpt[i3];
        if ((e3 & kPtePresent) == 0)
        {
            continue;
        }
        const u64 va3 = 0xFFFFFF8000000000ULL | (i3 << 30);
        if ((e3 & kPteHuge) != 0)
        {
            return {UserRootFault::kHugeLeaf, va3, leaves};
        }
        const u64* pd = to_virt(e3 & kPteAddrMask);
        for (u64 i2 = 0; i2 < kEntriesPerTable; ++i2)
        {
            const u64 e2 = pd[i2];
            if ((e2 & kPtePresent) == 0)
            {
                continue;
            }
            const u64 va2 = va3 | (i2 << 21);
            if ((e2 & kPteHuge) != 0)
            {
                return {UserRootFault::kHugeLeaf, va2, leaves};
            }
            const u64* pt = to_virt(e2 & kPteAddrMask);
            for (u64 i1 = 0; i1 < kEntriesPerTable; ++i1)
            {
                const u64 e1 = pt[i1];
                if ((e1 & kPtePresent) == 0)
                {
                    continue;
                }
                const u64 va = va2 | (i1 << 12);
                if ((e1 & (kPteUser | kPteGlobal)) != 0 || (e3 & kPteUser) != 0 || (e2 & kPteUser) != 0)
                {
                    return {UserRootFault::kUserLeaf, va, leaves};
                }
                if (!is_entry_va(va))
                {
                    return {UserRootFault::kOutsideEntrySet, va, leaves};
                }
                ++leaves;
            }
        }
    }
    return {UserRootFault::kNone, 0, leaves};
}

} // namespace duetos::mm::kpti
