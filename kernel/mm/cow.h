#pragma once

#include "util/types.h"

/*
 * DuetOS — copy-on-write PTE state machine (pure, header-only).
 *
 * Every function here is constexpr arithmetic over raw x86-64 leaf PTE
 * values. No kernel state, no locks, no allocation: the kernel
 * (kernel/mm/address_space.cpp) applies the decisions under its own locks,
 * and tests/host/test_mm_cow_pagecache_vdso.cpp drives the same functions
 * through the fork / write-in-parent / write-in-child / refcount-1 reuse /
 * munmap sequences.
 *
 * Software-available PTE bits used by the user-VM layer
 * (Intel SDM Vol. 3A §4.5, Table 4-19: bits 9..11 and 52..58 are ignored
 * by the MMU in a 4 KiB leaf PTE when CR4.PKE = 0):
 *
 *   bit  9  kPageUserEverWritable   (address_space.h, sticky W^X)
 *   bit 10  kPageUserJit            (address_space.h, temporal W^X)
 *   bit 11  kPageUserCow            logically writable; the hardware W bit
 *                                   is clear and a write fault copies the
 *                                   frame (or reuses it if it is no longer
 *                                   shared).
 *   bit 52  kPageUserShared         MAP_SHARED page (anonymous or file).
 *                                   Fork shares the frame and keeps W; no
 *                                   COW, ever.
 *   bit 53  kPageUserDontFork       MADV_DONTFORK: the child does not get
 *                                   this page at all.
 *   bit 54  kPageUserWipeOnFork     MADV_WIPEONFORK: the child gets a fresh
 *                                   zero page with the same protection.
 *   bit 55  kPageUserFileBacked     page is backed by a page-cache file frame
 *                                   (MAP_SHARED or unbroken MAP_PRIVATE).
 *                                   Preserved across mprotect and shared fork;
 *                                   cleared ONLY when a private COW break or
 *                                   deep-copy/wipe-on-fork installs a private
 *                                   anonymous frame, so truncate revocation
 *                                   (B22) distinguishes cache-backed pages
 *                                   from private COW copies cleanly.
 *   bit 56  kPageUserBorrowed       the frame belongs to another object (memfd,
 *                                   System V segment, section view, io_uring
 *                                   ring) and has no row in the owned-page
 *                                   ledger. Set only by
 *                                   AddressSpaceMapBorrowedRange, so asking
 *                                   who owns a page needs no ledger scan.
 *
 * Sharer counts come from kernel/mm/page_ref.h: `sharers` is the number of
 * owners in ADDITION to the caller (0 = exclusive).
 *
 * Thread-safety: pure functions, safe from any context.
 */

namespace duetos::mm
{

inline constexpr u64 kCowPtePresent = 1ULL << 0;
inline constexpr u64 kCowPteWritable = 1ULL << 1;
inline constexpr u64 kCowPteUser = 1ULL << 2;
inline constexpr u64 kCowPteAccessed = 1ULL << 5;
inline constexpr u64 kCowPteDirty = 1ULL << 6;
inline constexpr u64 kCowPteEverWritable = 1ULL << 9;
inline constexpr u64 kCowPteJit = 1ULL << 10;
inline constexpr u64 kCowPteNoExecute = 1ULL << 63;
inline constexpr u64 kCowPteAddrMask = 0x000FFFFFFFFFF000ULL;

inline constexpr u64 kPageUserCow = 1ULL << 11;
inline constexpr u64 kPageUserShared = 1ULL << 52;
inline constexpr u64 kPageUserDontFork = 1ULL << 53;
inline constexpr u64 kPageUserWipeOnFork = 1ULL << 54;
inline constexpr u64 kPageUserFileBacked = 1ULL << 55;
inline constexpr u64 kPageUserBorrowed = 1ULL << 56;

/// Software bits that describe the mapping (not the protection) and must
/// survive every protection rewrite of a present page.
inline constexpr u64 kPageUserSoftPolicyMask =
    kPageUserShared | kPageUserDontFork | kPageUserWipeOnFork | kPageUserFileBacked | kPageUserBorrowed;

/// True when the frame is one that other mappings see too: a write or a futex
/// wake through this page concerns them.
constexpr bool UserPteIsSharedObject(u64 pte)
{
    return (pte & (kPageUserShared | kPageUserBorrowed)) != 0;
}

/// True when the page may be written by user code, either directly (W set)
/// or after a COW break (Cow set).
constexpr bool UserPteLogicallyWritable(u64 pte)
{
    return (pte & (kCowPteWritable | kPageUserCow)) != 0;
}

enum class CowForkKind : u8
{
    Skip = 0,    // not present / MADV_DONTFORK: nothing in the child
    WipeZero,    // MADV_WIPEONFORK: child gets a fresh zero frame
    DeepCopy,    // JIT page or leased page: child gets a private copy now
    ShareRo,     // read-only private page: share the frame, no COW bit
    ShareCow,    // writable private page: share read-only with the COW bit
    ShareShared, // MAP_SHARED page: share the frame, keep W in both
};

/// Classify a parent leaf PTE for fork. `deep_copy_required` is set by the
/// caller for pages that must not be write-protected in the parent (a live
/// write lease pins W on them).
constexpr CowForkKind CowClassifyForFork(u64 pte, bool deep_copy_required)
{
    if ((pte & (kCowPtePresent | kCowPteUser)) != (kCowPtePresent | kCowPteUser))
        return CowForkKind::Skip;
    if ((pte & kPageUserDontFork) != 0)
        return CowForkKind::Skip;
    if ((pte & kPageUserWipeOnFork) != 0)
        return CowForkKind::WipeZero;
    if ((pte & kCowPteJit) != 0)
        return CowForkKind::DeepCopy;
    if ((pte & kPageUserShared) != 0)
        return CowForkKind::ShareShared;
    if (deep_copy_required)
        return CowForkKind::DeepCopy;
    if (UserPteLogicallyWritable(pte))
        return CowForkKind::ShareCow;
    return CowForkKind::ShareRo;
}

/// Parent PTE after fork. Only ShareCow changes it: W cleared, Cow set.
/// Frame, NX, sticky ever-writable, A/D and policy bits are untouched.
constexpr u64 CowParentPteAfterFork(u64 pte, CowForkKind kind)
{
    if (kind != CowForkKind::ShareCow)
        return pte;
    return (pte & ~kCowPteWritable) | kPageUserCow;
}

/// Flag bits (no frame address, no Present-dependent A/D state) to map the
/// child page with. `parent_after` is the value CowParentPteAfterFork
/// returned. The accessed and dirty bits start clear in the child: a shared
/// file page the child never wrote must not be written back on its behalf.
///
/// WipeZero: the child's fresh zero frame is exclusive, so a logically
/// writable parent page (W set, or W clear + Cow after an earlier fork) maps
/// it W, never Cow. Dropping only Cow from a W=0+Cow parent used to leave the
/// child a read-only, non-COW page whose first write faulted fatally
/// (deep-pass B21). A read-only parent page stays read-only.
constexpr u64 CowChildFlagsForFork(u64 parent_after, CowForkKind kind)
{
    const u64 flags = parent_after & ~kCowPteAddrMask & ~(kCowPteAccessed | kCowPteDirty);
    switch (kind)
    {
    case CowForkKind::DeepCopy:
        if ((flags & kCowPteJit) != 0)
            return ((flags & ~(kCowPteJit | kPageUserFileBacked)) | kCowPteNoExecute | kCowPteEverWritable);
        return flags & ~kPageUserFileBacked;
    case CowForkKind::WipeZero:
        if (UserPteLogicallyWritable(flags))
            return ((flags & ~(kPageUserCow | kPageUserFileBacked)) | kCowPteWritable | kCowPteEverWritable);
        return flags & ~(kPageUserCow | kPageUserFileBacked);
    case CowForkKind::ShareCow:
    case CowForkKind::ShareRo:
    case CowForkKind::ShareShared:
        return flags;
    case CowForkKind::Skip:
        break;
    }
    return 0;
}

enum class CowFaultAction : u8
{
    NotCow = 0,   // genuine protection fault (or not present): not ours
    Spurious,     // already writable: a peer resolved it; retry
    ReuseInPlace, // Cow page whose frame has no other owner: set W
    Copy,         // Cow page whose frame is shared: copy then remap
};

/// Decide what a WRITE fault on `pte` needs. `sharers` = owners besides us.
constexpr CowFaultAction CowDecideWriteFault(u64 pte, u32 sharers)
{
    if ((pte & (kCowPtePresent | kCowPteUser)) != (kCowPtePresent | kCowPteUser))
        return CowFaultAction::NotCow;
    if ((pte & kCowPteWritable) != 0)
        return CowFaultAction::Spurious;
    if ((pte & kPageUserCow) == 0)
        return CowFaultAction::NotCow;
    return sharers == 0 ? CowFaultAction::ReuseInPlace : CowFaultAction::Copy;
}

/// PTE after an in-place COW break: same frame, writable, Cow and FileBacked
/// cleared (private write on an exclusive frame turns it into a private copy).
constexpr u64 CowReusePte(u64 pte)
{
    return (pte | kCowPteWritable | kCowPteEverWritable) & ~(kPageUserCow | kPageUserFileBacked);
}

/// PTE after a copying COW break onto `new_frame`. A/D restart clear; the
/// write that faulted sets them again. FileBacked is cleared because the page
/// is now backed by an independent private anonymous frame.
constexpr u64 CowCopiedPte(u64 pte, u64 new_frame)
{
    const u64 flags = pte & ~kCowPteAddrMask & ~(kPageUserCow | kPageUserFileBacked | kCowPteAccessed | kCowPteDirty);
    return (new_frame & kCowPteAddrMask) | flags | kCowPteWritable | kCowPteEverWritable;
}

/// Apply a protection change to a present page. `merged` is the new PTE the
/// sticky-W^X merge produced (frame | flags | Present). `old_pte` is the
/// current PTE. Policy bits (including FileBacked) and A/D are carried over.
/// A writable request on a private page whose frame is shared or still
/// file-backed becomes Cow instead of W; a read-only request clears Cow.
constexpr u64 CowApplyProtect(u64 merged, u64 old_pte, u32 sharers)
{
    u64 out = (merged & ~(kPageUserCow | kPageUserSoftPolicyMask | kCowPteAccessed | kCowPteDirty)) |
              (old_pte & (kPageUserSoftPolicyMask | kCowPteAccessed | kCowPteDirty));
    if ((out & kCowPteWritable) != 0 && (old_pte & kPageUserShared) == 0 &&
        (sharers != 0 || (old_pte & kPageUserFileBacked) != 0))
    {
        out = (out & ~kCowPteWritable) | kPageUserCow;
    }
    return out;
}

/// A JIT page flips W on and off directly, so it must never alias a shared
/// or COW frame.
constexpr bool CowPteMayBecomeJit(u64 pte, u32 sharers)
{
    return sharers == 0 && (pte & (kPageUserCow | kPageUserShared)) == 0;
}

/// Shared-file dirty harvest: true when a retired/unmapped PTE carried a
/// hardware-dirty MAP_SHARED page whose contents must reach the page cache.
constexpr bool CowPteNeedsDirtyNote(u64 pte)
{
    return (pte & (kPageUserShared | kCowPteDirty)) == (kPageUserShared | kCowPteDirty);
}

static_assert(CowClassifyForFork(kCowPtePresent | kCowPteUser | kCowPteWritable, false) == CowForkKind::ShareCow);
static_assert(CowDecideWriteFault(kCowPtePresent | kCowPteUser | kPageUserCow, 0) == CowFaultAction::ReuseInPlace);
static_assert(CowDecideWriteFault(kCowPtePresent | kCowPteUser | kPageUserCow, 1) == CowFaultAction::Copy);
// B21: a WIPEONFORK page that an earlier fork already made W=0+Cow gives the
// child a writable, non-COW zero page; a read-only one stays read-only.
static_assert((CowChildFlagsForFork(kCowPtePresent | kCowPteUser | kPageUserCow | kPageUserWipeOnFork,
                                    CowForkKind::WipeZero) &
               (kCowPteWritable | kPageUserCow)) == kCowPteWritable);
static_assert((CowChildFlagsForFork(kCowPtePresent | kCowPteUser | kPageUserWipeOnFork, CowForkKind::WipeZero) &
               (kCowPteWritable | kPageUserCow)) == 0);
static_assert((CowReusePte(kCowPtePresent | kPageUserCow) & kPageUserCow) == 0);
// B22 provenance: mprotect(PROT_READ) preserves kPageUserFileBacked on unbroken
// MAP_PRIVATE file pages; COW break clears it and subsequent fork() keeps it clear.
static_assert((CowApplyProtect(kCowPtePresent | kCowPteUser | kCowPteEverWritable,
                               kCowPtePresent | kCowPteUser | kCowPteEverWritable | kPageUserCow | kPageUserFileBacked,
                               1) &
               (kPageUserCow | kPageUserFileBacked)) == kPageUserFileBacked);
static_assert((CowCopiedPte(kCowPtePresent | kCowPteUser | kPageUserCow | kPageUserFileBacked, 0x2000) &
               (kPageUserCow | kPageUserFileBacked)) == 0);
static_assert((CowParentPteAfterFork(CowCopiedPte(kCowPtePresent | kCowPteUser | kPageUserCow | kPageUserFileBacked,
                                                  0x2000),
                                     CowForkKind::ShareCow) &
               (kPageUserCow | kPageUserFileBacked)) == kPageUserCow);
static_assert((CowChildFlagsForFork(kCowPtePresent | kCowPteUser | kPageUserFileBacked, CowForkKind::DeepCopy) &
               kPageUserFileBacked) == 0);

} // namespace duetos::mm
