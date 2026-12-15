// SPDX-License-Identifier: MIT
//
// tests/host/test_mm_cow_pagecache_vdso.cpp
//
// Host tests for three pure memory-management cores:
//   - kernel/mm/cow.h              copy-on-write PTE state machine. A tiny
//                                  address-space model (PTE words + frame
//                                  refcounts + frame contents) is driven
//                                  through fork / write-in-parent / write-in-
//                                  child / reuse-at-sharers==0 / munmap.
//   - kernel/mm/page_cache_core.h  page-cache index: lookup, insert, backward-
//                                  shift delete, LRU victim choice, ascending
//                                  writeback order, dirty-before-IO protocol.
//   - kernel/mm/vdso_vvar.h        vDSO data page ABI, 64x64 scale, seqlock
//                                  reader (SeqRead) incl. a deterministic
//                                  concurrent-writer simulation and a real
//                                  two-thread stress (TSan-clean: all shared
//                                  words are std::atomic, seq_cst, no fences).
//   - the built vDSO image (tools/build/build-linux-vdso.sh output): parsed as
//                                  an ELF64 from the generated header. That
//                                  header only exists after running the build
//                                  script, so this section is compiled when the
//                                  build defines DUETOS_LINUX_VDSO_HEADER to
//                                  its absolute path (see CMake wiring in the
//                                  report); otherwise it is compiled out and
//                                  the test prints a notice.
//
// Compiles cleanly under g++ / clang++ -std=c++23 -Wall -Wextra -Werror
// -Wshadow -Wconversion -Wsign-conversion -fsanitize=address,undefined, and
// clang++ -fsanitize=thread.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"
#include "mm/cow.h"
#include "mm/page_cache_core.h"
#include "mm/vdso_vvar.h"

#ifdef DUETOS_LINUX_VDSO_HEADER
#include DUETOS_LINUX_VDSO_HEADER
#endif

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <random>
#include <thread>
#include <utility>
#include <vector>

using namespace duetos;
using namespace duetos::mm;

namespace
{

// ===========================================================================
// COW
// ===========================================================================

constexpr u64 kBase = kCowPtePresent | kCowPteUser | kCowPteAccessed;
constexpr u64 kRwPrivate = kBase | kCowPteWritable | kCowPteEverWritable;

struct CowWorld
{
    std::map<u64, int> refs;  // frame -> owner count
    std::map<u64, int> bytes; // frame -> contents (one int stands for the page)
    u64 next = 0x100000;

    u64 Alloc(int value)
    {
        const u64 f = next;
        next += 0x1000;
        refs[f] = 1;
        bytes[f] = value;
        return f;
    }
    u32 Sharers(u64 frame) const { return static_cast<u32>(refs.at(frame) - 1); }
    void Drop(u64 frame)
    {
        if (--refs[frame] == 0)
        {
            refs.erase(frame);
            bytes.erase(frame);
        }
    }
};

struct CowSpace
{
    std::vector<u64> pte;
};

u64 FrameOf(u64 pte)
{
    return pte & kCowPteAddrMask;
}

void ForkInto(CowWorld& w, CowSpace& parent, CowSpace& child, const std::vector<bool>& deep = {})
{
    child.pte.assign(parent.pte.size(), 0);
    for (std::size_t i = 0; i < parent.pte.size(); ++i)
    {
        const u64 p = parent.pte[i];
        const CowForkKind kind = CowClassifyForFork(p, i < deep.size() && deep[i]);
        const u64 after = CowParentPteAfterFork(p, kind);
        const u64 flags = CowChildFlagsForFork(after, kind);
        switch (kind)
        {
        case CowForkKind::Skip:
            break;
        case CowForkKind::WipeZero:
            child.pte[i] = w.Alloc(0) | flags;
            break;
        case CowForkKind::DeepCopy:
            child.pte[i] = w.Alloc(w.bytes[FrameOf(p)]) | flags;
            break;
        case CowForkKind::ShareRo:
        case CowForkKind::ShareCow:
        case CowForkKind::ShareShared:
            parent.pte[i] = after;
            ++w.refs[FrameOf(p)];
            child.pte[i] = FrameOf(p) | flags;
            break;
        }
    }
}

// Returns false for a genuine protection fault (NotCow).
bool WritePage(CowWorld& w, CowSpace& s, std::size_t i, int value)
{
    u64& pte = s.pte[i];
    const u64 frame = FrameOf(pte);
    const CowFaultAction act = CowDecideWriteFault(pte, (pte & kCowPtePresent) ? w.Sharers(frame) : 0u);
    switch (act)
    {
    case CowFaultAction::NotCow:
        return false;
    case CowFaultAction::Spurious:
        break;
    case CowFaultAction::ReuseInPlace:
        pte = CowReusePte(pte);
        break;
    case CowFaultAction::Copy:
    {
        const u64 nf = w.Alloc(w.bytes[frame]);
        w.Drop(frame);
        pte = CowCopiedPte(pte, nf);
        break;
    }
    }
    w.bytes[FrameOf(pte)] = value;
    return true;
}

int ReadPage(CowWorld& w, const CowSpace& s, std::size_t i)
{
    return w.bytes.at(FrameOf(s.pte[i]));
}

void Unmap(CowWorld& w, CowSpace& s, std::size_t i)
{
    if (s.pte[i] & kCowPtePresent)
        w.Drop(FrameOf(s.pte[i]));
    s.pte[i] = 0;
}

void TestCowForkMarksBothSidesReadOnlyCow()
{
    const u64 p = kRwPrivate | kCowPteNoExecute | kCowPteDirty | 0x5000;
    EXPECT_EQ(CowClassifyForFork(p, false), CowForkKind::ShareCow);
    const u64 after = CowParentPteAfterFork(p, CowForkKind::ShareCow);
    EXPECT_EQ(after & kCowPteWritable, 0ull);
    EXPECT_EQ(after & kPageUserCow, kPageUserCow);
    // Frame, NX, ever-writable, A/D untouched in the parent.
    EXPECT_EQ(after & kCowPteAddrMask, 0x5000ull);
    EXPECT_EQ(after & kCowPteNoExecute, kCowPteNoExecute);
    EXPECT_EQ(after & kCowPteEverWritable, kCowPteEverWritable);
    EXPECT_EQ(after & (kCowPteAccessed | kCowPteDirty), p & (kCowPteAccessed | kCowPteDirty));
    const u64 cf = CowChildFlagsForFork(after, CowForkKind::ShareCow);
    EXPECT_EQ(cf & kCowPteWritable, 0ull);
    EXPECT_EQ(cf & kPageUserCow, kPageUserCow);
    EXPECT_EQ(cf & kCowPteAddrMask, 0ull);
    EXPECT_EQ(cf & (kCowPteAccessed | kCowPteDirty), 0ull); // child starts clean
    EXPECT_EQ(cf & kCowPteNoExecute, kCowPteNoExecute);
    EXPECT_TRUE(UserPteLogicallyWritable(after));
    EXPECT_TRUE(UserPteLogicallyWritable(cf));
}

void TestCowForkThenParentWrite()
{
    CowWorld w;
    CowSpace parent, child;
    parent.pte = {w.Alloc(11) | kRwPrivate};
    const u64 frame = FrameOf(parent.pte[0]);
    ForkInto(w, parent, child);
    EXPECT_EQ(FrameOf(child.pte[0]), frame);
    EXPECT_EQ(w.refs[frame], 2);
    EXPECT_TRUE(WritePage(w, parent, 0, 22));
    EXPECT_NE(FrameOf(parent.pte[0]), frame); // parent got a copy
    EXPECT_EQ(FrameOf(child.pte[0]), frame);
    EXPECT_EQ(ReadPage(w, parent, 0), 22);
    EXPECT_EQ(ReadPage(w, child, 0), 11); // child unchanged
    EXPECT_EQ(w.refs[frame], 1);
    EXPECT_TRUE((parent.pte[0] & kCowPteWritable) != 0);
    EXPECT_EQ(parent.pte[0] & kPageUserCow, 0ull);
    EXPECT_EQ(parent.pte[0] & kCowPteDirty, 0ull); // A/D restart clear
}

void TestCowForkThenChildWriteThenParentReuses()
{
    CowWorld w;
    CowSpace parent, child;
    parent.pte = {w.Alloc(5) | kRwPrivate};
    const u64 frame = FrameOf(parent.pte[0]);
    ForkInto(w, parent, child);
    EXPECT_TRUE(WritePage(w, child, 0, 6));
    EXPECT_EQ(ReadPage(w, parent, 0), 5);
    EXPECT_EQ(ReadPage(w, child, 0), 6);
    EXPECT_NE(FrameOf(child.pte[0]), frame);
    // Parent is now the sole owner: still Cow-marked, write reuses in place.
    EXPECT_EQ(w.refs[frame], 1);
    EXPECT_EQ(CowDecideWriteFault(parent.pte[0], w.Sharers(frame)), CowFaultAction::ReuseInPlace);
    const u64 before_frames = static_cast<u64>(w.refs.size());
    EXPECT_TRUE(WritePage(w, parent, 0, 7));
    EXPECT_EQ(FrameOf(parent.pte[0]), frame); // same frame, no copy
    EXPECT_EQ(static_cast<u64>(w.refs.size()), before_frames);
    EXPECT_EQ(ReadPage(w, parent, 0), 7);
    EXPECT_EQ(ReadPage(w, child, 0), 6);
}

void TestCowMunmapDropsSharerSoSurvivorReuses()
{
    CowWorld w;
    CowSpace parent, child;
    parent.pte = {w.Alloc(1) | kRwPrivate};
    const u64 frame = FrameOf(parent.pte[0]);
    ForkInto(w, parent, child);
    Unmap(w, child, 0); // munmap in the child
    EXPECT_EQ(w.refs[frame], 1);
    EXPECT_TRUE(WritePage(w, parent, 0, 2));
    EXPECT_EQ(FrameOf(parent.pte[0]), frame); // reused, no copy
    EXPECT_EQ(w.refs.size(), 1u);
    EXPECT_EQ(ReadPage(w, parent, 0), 2);
}

void TestCowThreeWayShareAndSpurious()
{
    CowWorld w;
    CowSpace a, b, c;
    a.pte = {w.Alloc(9) | kRwPrivate};
    const u64 frame = FrameOf(a.pte[0]);
    ForkInto(w, a, b);
    ForkInto(w, a, c); // second fork of the (already Cow) parent
    EXPECT_EQ(w.refs[frame], 3);
    EXPECT_TRUE(WritePage(w, b, 0, 10));
    EXPECT_EQ(w.refs[frame], 2);
    EXPECT_TRUE(WritePage(w, c, 0, 11));
    EXPECT_EQ(w.refs[frame], 1);
    EXPECT_EQ(ReadPage(w, a, 0), 9);
    EXPECT_EQ(ReadPage(w, b, 0), 10);
    EXPECT_EQ(ReadPage(w, c, 0), 11);
    // Already writable: a peer resolved the fault, write is spurious.
    EXPECT_EQ(CowDecideWriteFault(b.pte[0], 0), CowFaultAction::Spurious);
    EXPECT_EQ(CowDecideWriteFault(b.pte[0], 5), CowFaultAction::Spurious);
}

void TestCowNotCowFaults()
{
    // Not present, not user, read-only without Cow bit: genuine faults.
    EXPECT_EQ(CowDecideWriteFault(0, 0), CowFaultAction::NotCow);
    EXPECT_EQ(CowDecideWriteFault(kCowPtePresent | kPageUserCow, 0), CowFaultAction::NotCow);
    EXPECT_EQ(CowDecideWriteFault(kCowPtePresent | kCowPteUser, 0), CowFaultAction::NotCow);
    EXPECT_EQ(CowDecideWriteFault(kCowPteUser | kPageUserCow, 3), CowFaultAction::NotCow);
    // A MAP_SHARED read-only page never COWs.
    EXPECT_EQ(CowDecideWriteFault(kCowPtePresent | kCowPteUser | kPageUserShared, 2), CowFaultAction::NotCow);
}

void TestCowSharedPagesStayWritableAndShared()
{
    CowWorld w;
    CowSpace parent, child;
    parent.pte = {w.Alloc(1) | kRwPrivate | kPageUserShared};
    const u64 before = parent.pte[0];
    EXPECT_EQ(CowClassifyForFork(before, false), CowForkKind::ShareShared);
    ForkInto(w, parent, child);
    EXPECT_EQ(parent.pte[0], before); // parent PTE bit-identical
    EXPECT_TRUE((parent.pte[0] & kCowPteWritable) != 0);
    EXPECT_EQ(parent.pte[0] & kPageUserCow, 0ull);
    EXPECT_TRUE((child.pte[0] & kCowPteWritable) != 0);
    EXPECT_EQ(child.pte[0] & kPageUserCow, 0ull);
    EXPECT_TRUE((child.pte[0] & kPageUserShared) != 0);
    EXPECT_EQ(FrameOf(child.pte[0]), FrameOf(parent.pte[0]));
    // Writes are visible to both.
    EXPECT_TRUE(WritePage(w, child, 0, 77));
    EXPECT_EQ(ReadPage(w, parent, 0), 77);
}

void TestCowDontForkAndWipeOnFork()
{
    CowWorld w;
    CowSpace parent, child;
    parent.pte = {
        w.Alloc(1) | kRwPrivate | kPageUserDontFork,
        w.Alloc(2) | kRwPrivate | kPageUserWipeOnFork,
        0, // not present
        w.Alloc(3) | kCowPtePresent | kCowPteWritable,                 // supervisor page
        w.Alloc(4) | kRwPrivate | kPageUserDontFork | kPageUserShared, // DONTFORK beats SHARED
        w.Alloc(5) | kRwPrivate | kPageUserDontFork | kPageUserWipeOnFork, // DONTFORK beats WIPEONFORK
    };
    const u64 f1 = FrameOf(parent.pte[1]);
    const u64 saved1 = parent.pte[1];
    ForkInto(w, parent, child);
    EXPECT_EQ(child.pte[0], 0ull);
    EXPECT_EQ(child.pte[2], 0ull);
    EXPECT_EQ(child.pte[3], 0ull);
    EXPECT_EQ(child.pte[4], 0ull);
    EXPECT_EQ(child.pte[5], 0ull);
    EXPECT_EQ(CowClassifyForFork(parent.pte[0], false), CowForkKind::Skip);
    // WIPEONFORK: child has its own zero frame, same protection, no Cow bit;
    // parent untouched (still writable, frame not shared).
    EXPECT_NE(FrameOf(child.pte[1]), f1);
    EXPECT_EQ(ReadPage(w, child, 1), 0);
    EXPECT_EQ(ReadPage(w, parent, 1), 2);
    EXPECT_EQ(parent.pte[1], saved1);
    EXPECT_EQ(w.refs[f1], 1);
    EXPECT_TRUE((child.pte[1] & kCowPteWritable) != 0);
    EXPECT_EQ(child.pte[1] & kPageUserCow, 0ull);
    EXPECT_TRUE((child.pte[1] & kPageUserWipeOnFork) != 0);
    EXPECT_EQ(child.pte[1] & (kCowPteAccessed | kCowPteDirty), 0ull);
    // Skipped pages leave their frames un-shared.
    EXPECT_EQ(w.refs[FrameOf(parent.pte[0])], 1);
}

void TestCowDeepCopyAndReadOnly()
{
    CowWorld w;
    CowSpace parent, child;
    const u64 jit = kRwPrivate | kCowPteJit;
    parent.pte = {
        w.Alloc(1) | jit,                              // JIT: deep copy, child NX, no JIT
        w.Alloc(2) | kRwPrivate,                       // lease: caller forces deep copy
        w.Alloc(3) | kBase | kCowPteNoExecute,         // read-only private
    };
    ForkInto(w, parent, child, {false, true, false});
    EXPECT_EQ(CowClassifyForFork(parent.pte[0], false), CowForkKind::DeepCopy);
    EXPECT_NE(FrameOf(child.pte[0]), FrameOf(parent.pte[0]));
    EXPECT_EQ(ReadPage(w, child, 0), 1);
    EXPECT_EQ(child.pte[0] & kCowPteJit, 0ull);
    EXPECT_EQ(child.pte[0] & kCowPteNoExecute, kCowPteNoExecute);
    EXPECT_EQ(child.pte[0] & kCowPteEverWritable, kCowPteEverWritable);
    EXPECT_EQ(parent.pte[0] & kCowPteWritable, kCowPteWritable); // parent left alone
    EXPECT_EQ(parent.pte[0] & kPageUserCow, 0ull);
    EXPECT_NE(FrameOf(child.pte[1]), FrameOf(parent.pte[1]));
    EXPECT_EQ(parent.pte[1] & kCowPteWritable, kCowPteWritable);
    // Read-only private page: shared, no Cow bit in either.
    EXPECT_EQ(CowClassifyForFork(parent.pte[2], false), CowForkKind::ShareRo);
    EXPECT_EQ(FrameOf(child.pte[2]), FrameOf(parent.pte[2]));
    EXPECT_EQ(child.pte[2] & (kPageUserCow | kCowPteWritable), 0ull);
    EXPECT_EQ(parent.pte[2] & (kPageUserCow | kCowPteWritable), 0ull);
    EXPECT_FALSE(WritePage(w, child, 2, 9)); // genuine fault
    // Not-present / supervisor pages are skipped regardless of deep flag.
    EXPECT_EQ(CowClassifyForFork(0, true), CowForkKind::Skip);
    EXPECT_EQ(CowChildFlagsForFork(kRwPrivate, CowForkKind::Skip), 0ull);
}

void TestCowProtectAndJitHelpers()
{
    const u64 old_shared_frame = kBase | kPageUserCow | 0x7000;
    // Writable request on a private page with other sharers -> Cow, W clear.
    u64 merged = kBase | kCowPteWritable | 0x7000;
    u64 out = CowApplyProtect(merged, old_shared_frame, 1);
    EXPECT_EQ(out & kCowPteWritable, 0ull);
    EXPECT_EQ(out & kPageUserCow, kPageUserCow);
    // Exclusive: plain W, Cow cleared.
    out = CowApplyProtect(merged, old_shared_frame, 0);
    EXPECT_EQ(out & kCowPteWritable, kCowPteWritable);
    EXPECT_EQ(out & kPageUserCow, 0ull);
    // Read-only request clears Cow and keeps policy bits + A/D from old.
    const u64 old_policy = kRwPrivate | kPageUserCow | kPageUserDontFork | kCowPteDirty;
    out = CowApplyProtect(kBase & ~kCowPteAccessed, old_policy, 1);
    EXPECT_EQ(out & kPageUserCow, 0ull);
    EXPECT_EQ(out & kCowPteWritable, 0ull);
    EXPECT_EQ(out & kPageUserDontFork, kPageUserDontFork);
    EXPECT_EQ(out & kCowPteDirty, kCowPteDirty);
    EXPECT_EQ(out & kCowPteAccessed, kCowPteAccessed);
    // MAP_SHARED stays writable even with sharers.
    out = CowApplyProtect(merged, kBase | kPageUserShared | kCowPteWritable, 4);
    EXPECT_EQ(out & kCowPteWritable, kCowPteWritable);
    EXPECT_EQ(out & kPageUserShared, kPageUserShared);
    EXPECT_EQ(out & kPageUserCow, 0ull);

    EXPECT_TRUE(CowPteMayBecomeJit(kRwPrivate, 0));
    EXPECT_FALSE(CowPteMayBecomeJit(kRwPrivate, 1));
    EXPECT_FALSE(CowPteMayBecomeJit(kRwPrivate | kPageUserCow, 0));
    EXPECT_FALSE(CowPteMayBecomeJit(kRwPrivate | kPageUserShared, 0));

    EXPECT_TRUE(CowPteNeedsDirtyNote(kRwPrivate | kPageUserShared | kCowPteDirty));
    EXPECT_FALSE(CowPteNeedsDirtyNote(kRwPrivate | kPageUserShared));
    EXPECT_FALSE(CowPteNeedsDirtyNote(kRwPrivate | kCowPteDirty));

    // Copied PTE: new frame, W set, Cow/A/D cleared, policy and NX kept.
    const u64 src = kBase | kPageUserCow | kCowPteDirty | kCowPteNoExecute | kPageUserWipeOnFork | 0x9000;
    const u64 cp = CowCopiedPte(src, 0xABC000);
    EXPECT_EQ(cp & kCowPteAddrMask, 0xABC000ull);
    EXPECT_EQ(cp & kCowPteWritable, kCowPteWritable);
    EXPECT_EQ(cp & (kPageUserCow | kCowPteAccessed | kCowPteDirty), 0ull);
    EXPECT_EQ(cp & kCowPteNoExecute, kCowPteNoExecute);
    EXPECT_EQ(cp & kPageUserWipeOnFork, kPageUserWipeOnFork);
}

// ===========================================================================
// Page cache
// ===========================================================================

struct Cache
{
    static constexpr u32 kCap = 8;
    static constexpr u32 kTable = 16;
    pagecache::Slot slots[kCap];
    u32 keys[kTable];
    u32 frames[kTable];
    pagecache::Core core;
    Cache() { EXPECT_TRUE(pagecache::CoreInit(core, slots, kCap, keys, frames, kTable)); }
};

void TestPageCacheInitValidation()
{
    pagecache::Slot s[4];
    u32 kt[8], ft[8];
    pagecache::Core c{};
    EXPECT_TRUE(pagecache::CoreInit(c, s, 4, kt, ft, 8));
    EXPECT_EQ(c.used, 0u);
    EXPECT_FALSE(pagecache::CoreInit(c, s, 4, kt, ft, 6)); // not power of two
    EXPECT_FALSE(pagecache::CoreInit(c, s, 5, kt, ft, 8)); // load > 0.5
    EXPECT_FALSE(pagecache::CoreInit(c, s, 0, kt, ft, 8));
    EXPECT_FALSE(pagecache::CoreInit(c, nullptr, 4, kt, ft, 8));
    EXPECT_FALSE(pagecache::CoreInit(c, s, 4, nullptr, ft, 8));
    EXPECT_FALSE(pagecache::CoreInit(c, s, 4, kt, nullptr, 8));
    EXPECT_FALSE(pagecache::CoreInit(c, s, 4, kt, ft, 0));
}

void TestPageCacheLookupInsertRemove()
{
    Cache k;
    auto& c = k.core;
    EXPECT_EQ(pagecache::CoreLookup(c, 1, 0), pagecache::kNone);
    const u32 a = pagecache::CoreInsert(c, 1, 0, 0x1000);
    const u32 b = pagecache::CoreInsert(c, 1, 1, 0x2000);
    const u32 d = pagecache::CoreInsert(c, 2, 0, 0x3000); // same index, other file
    EXPECT_NE(a, pagecache::kNone);
    EXPECT_NE(b, pagecache::kNone);
    EXPECT_NE(d, pagecache::kNone);
    EXPECT_EQ(c.used, 3u);
    EXPECT_EQ(pagecache::CoreLookup(c, 1, 0), a);
    EXPECT_EQ(pagecache::CoreLookup(c, 1, 1), b);
    EXPECT_EQ(pagecache::CoreLookup(c, 2, 0), d);
    EXPECT_EQ(pagecache::CoreLookup(c, 2, 1), pagecache::kNone);
    EXPECT_EQ(pagecache::CoreLookupFrame(c, 0x2000), b);
    EXPECT_EQ(pagecache::CoreLookupFrame(c, 0x9000), pagecache::kNone);
    // Invalid / duplicate inserts rejected and leave state alone.
    EXPECT_EQ(pagecache::CoreInsert(c, 0, 5, 0x4000), pagecache::kNone);   // file 0 = free marker
    EXPECT_EQ(pagecache::CoreInsert(c, 3, 5, 0), pagecache::kNone);        // frame 0
    EXPECT_EQ(pagecache::CoreInsert(c, 1, 0, 0x5000), pagecache::kNone);   // dup key
    EXPECT_EQ(pagecache::CoreInsert(c, 3, 3, 0x2000), pagecache::kNone);   // dup frame
    EXPECT_EQ(c.used, 3u);
    EXPECT_EQ(pagecache::CoreLookup(c, 0, 0), pagecache::kNone);
    EXPECT_EQ(pagecache::CoreLookupFrame(c, 0), pagecache::kNone);
    // Remove: both indexes forget it, the others survive, the slot is reusable.
    pagecache::CoreRemove(c, b);
    EXPECT_EQ(c.used, 2u);
    EXPECT_EQ(pagecache::CoreLookup(c, 1, 1), pagecache::kNone);
    EXPECT_EQ(pagecache::CoreLookupFrame(c, 0x2000), pagecache::kNone);
    EXPECT_EQ(pagecache::CoreLookup(c, 1, 0), a);
    EXPECT_EQ(pagecache::CoreLookup(c, 2, 0), d);
    pagecache::CoreRemove(c, b); // double remove is a no-op
    pagecache::CoreRemove(c, 999);
    EXPECT_EQ(c.used, 2u);
    EXPECT_NE(pagecache::CoreInsert(c, 1, 1, 0x2000), pagecache::kNone);
    EXPECT_EQ(c.used, 3u);
}

void TestPageCacheCapacityFull()
{
    Cache k;
    auto& c = k.core;
    for (u32 i = 0; i < Cache::kCap; ++i)
        EXPECT_NE(pagecache::CoreInsert(c, 7, i, 0x1000ull * (i + 1)), pagecache::kNone);
    EXPECT_EQ(c.used, Cache::kCap);
    EXPECT_EQ(pagecache::CoreInsert(c, 7, 100, 0x99000), pagecache::kNone); // full
    EXPECT_EQ(c.used, Cache::kCap);
    for (u32 i = 0; i < Cache::kCap; ++i) // everything still findable
        EXPECT_NE(pagecache::CoreLookup(c, 7, i), pagecache::kNone);
    // Freeing one slot makes room again.
    pagecache::CoreRemove(c, pagecache::CoreLookup(c, 7, 3));
    EXPECT_NE(pagecache::CoreInsert(c, 7, 100, 0x99000), pagecache::kNone);
    EXPECT_EQ(pagecache::CoreLookup(c, 7, 3), pagecache::kNone);
}

void TestPageCacheBackwardShiftWrapAround()
{
    // Find keys whose home bucket is the LAST bucket so the probe cluster
    // wraps to bucket 0; removing the head must keep the rest reachable.
    Cache k;
    auto& c = k.core;
    std::vector<u64> idx;
    for (u64 i = 0; idx.size() < 4 && i < 100000; ++i)
        if (pagecache::detail::KeyHome(c, 5, i) == Cache::kTable - 1u)
            idx.push_back(i);
    EXPECT_EQ(idx.size(), 4u);
    if (idx.size() != 4u)
        return;
    u32 s[4];
    for (std::size_t i = 0; i < 4; ++i)
    {
        s[i] = pagecache::CoreInsert(c, 5, idx[i], 0x1000ull * (i + 1));
        EXPECT_NE(s[i], pagecache::kNone);
    }
    pagecache::CoreRemove(c, s[0]);
    EXPECT_EQ(pagecache::CoreLookup(c, 5, idx[0]), pagecache::kNone);
    for (std::size_t i = 1; i < 4; ++i)
        EXPECT_EQ(pagecache::CoreLookup(c, 5, idx[i]), s[i]);
    pagecache::CoreRemove(c, s[2]);
    EXPECT_EQ(pagecache::CoreLookup(c, 5, idx[1]), s[1]);
    EXPECT_EQ(pagecache::CoreLookup(c, 5, idx[3]), s[3]);
    EXPECT_EQ(pagecache::CoreLookup(c, 5, idx[2]), pagecache::kNone);
}

void TestPageCacheRandomAgainstReferenceModel()
{
    Cache k;
    auto& c = k.core;
    std::mt19937 rng(0xC0FFEEu); // fixed seed: deterministic
    std::map<std::pair<u64, u64>, u64> ref;
    u64 next_frame = 0x1000;
    for (int step = 0; step < 4000; ++step)
    {
        const u64 file = 1 + rng() % 3;
        const u64 idx = rng() % 6;
        const auto key = std::make_pair(file, idx);
        if (rng() % 2 == 0)
        {
            const u64 f = next_frame;
            next_frame += 0x1000;
            const u32 s = pagecache::CoreInsert(c, file, idx, f);
            const bool expect_ok = ref.find(key) == ref.end() && ref.size() < Cache::kCap;
            EXPECT_EQ(s != pagecache::kNone, expect_ok);
            if (s != pagecache::kNone)
                ref[key] = f;
        }
        else
        {
            const u32 s = pagecache::CoreLookup(c, file, idx);
            EXPECT_EQ(s != pagecache::kNone, ref.count(key) == 1u);
            if (s != pagecache::kNone)
            {
                pagecache::CoreRemove(c, s);
                ref.erase(key);
            }
        }
        EXPECT_EQ(c.used, static_cast<u32>(ref.size()));
        for (u64 f2 = 1; f2 <= 3; ++f2)
            for (u64 i2 = 0; i2 < 6; ++i2)
            {
                const auto it = ref.find(std::make_pair(f2, i2));
                const u32 got = pagecache::CoreLookup(c, f2, i2);
                EXPECT_EQ(got != pagecache::kNone, it != ref.end());
                if (it != ref.end() && got != pagecache::kNone)
                {
                    EXPECT_EQ(c.slots[got].frame, it->second);
                    EXPECT_EQ(pagecache::CoreLookupFrame(c, it->second), got);
                }
            }
        if (::duetos_host_test::failure_count() > 20)
            return; // do not drown the log
    }
}

void TestPageCacheLruEvictionSkipsDirtyMappedInflight()
{
    Cache k;
    auto& c = k.core;
    u32 s[5];
    for (u32 i = 0; i < 5; ++i)
        s[i] = pagecache::CoreInsert(c, 1, i, 0x1000ull * (i + 1));
    const auto none_mapped = [](u64) { return false; };
    // Oldest insert is the victim.
    EXPECT_EQ(pagecache::CorePickVictim(c, none_mapped), s[0]);
    // Touch refreshes recency.
    pagecache::CoreTouch(c, s[0]);
    EXPECT_EQ(pagecache::CorePickVictim(c, none_mapped), s[1]);
    // Dirty slot skipped.
    pagecache::CoreMarkDirty(c, s[1]);
    EXPECT_EQ(pagecache::CorePickVictim(c, none_mapped), s[2]);
    // Mapped frame skipped.
    const u64 mapped_frame = c.slots[s[2]].frame;
    EXPECT_EQ(pagecache::CorePickVictim(c, [mapped_frame](u64 f) { return f == mapped_frame; }), s[3]);
    // In-flight writeback skipped (dirty already cleared, writeback set).
    u32 gen = 0;
    EXPECT_TRUE(pagecache::CoreBeginWriteback(c, s[1], &gen));
    EXPECT_EQ(c.slots[s[1]].dirty, 0u);
    EXPECT_EQ(pagecache::CorePickVictim(c, [mapped_frame](u64 f) { return f == mapped_frame; }), s[3]);
    // After a successful clean writeback s[1] is evictable again, and is the
    // oldest remaining (s[0] was touched).
    EXPECT_TRUE(pagecache::CoreEndWriteback(c, s[1], gen, true));
    EXPECT_EQ(pagecache::CorePickVictim(c, none_mapped), s[1]);
    // Everything ineligible -> kNone.
    EXPECT_EQ(pagecache::CorePickVictim(c, [](u64) { return true; }), pagecache::kNone);
    // Empty cache -> kNone.
    Cache empty;
    EXPECT_EQ(pagecache::CorePickVictim(empty.core, none_mapped), pagecache::kNone);
    // Touch / MarkDirty on a free or out-of-range slot are no-ops.
    pagecache::CoreTouch(empty.core, 3);
    pagecache::CoreMarkDirty(empty.core, 3);
    pagecache::CoreMarkDirty(empty.core, 1000);
    EXPECT_EQ(empty.slots[3].dirty, 0u);
}

void TestPageCacheCollectDirtyAscendingOrder()
{
    Cache k;
    auto& c = k.core;
    const u64 order[] = {5, 1, 7, 3, 0, 6};
    for (std::size_t i = 0; i < 6; ++i)
    {
        const u32 s = pagecache::CoreInsert(c, 4, order[i], 0x1000ull * (i + 1));
        pagecache::CoreMarkDirty(c, s);
    }
    pagecache::CoreMarkDirty(c, pagecache::CoreInsert(c, 9, 2, 0x70000)); // other file
    pagecache::CoreInsert(c, 4, 4, 0x80000);                               // clean page of file 4
    u32 out[8];
    u32 n = pagecache::CoreCollectDirty(c, 4, out, 8);
    EXPECT_EQ(n, 6u);
    const u64 want[] = {0, 1, 3, 5, 6, 7};
    for (u32 i = 0; i < n && i < 6; ++i)
        EXPECT_EQ(c.slots[out[i]].index, want[i]);
    // Truncation keeps the LOWEST indexes, still ascending.
    n = pagecache::CoreCollectDirty(c, 4, out, 3);
    EXPECT_EQ(n, 3u);
    for (u32 i = 0; i < n && i < 3; ++i)
        EXPECT_EQ(c.slots[out[i]].index, want[i]);
    EXPECT_EQ(pagecache::CoreCollectDirty(c, 4, out, 0), 0u);
    EXPECT_EQ(pagecache::CoreCollectDirty(c, 0, out, 8), 0u);
    EXPECT_EQ(pagecache::CoreCollectDirty(c, 77, out, 8), 0u);
    // In-flight slots are not collected again.
    u32 gen = 0;
    EXPECT_TRUE(pagecache::CoreBeginWriteback(c, pagecache::CoreLookup(c, 4, 0), &gen));
    n = pagecache::CoreCollectDirty(c, 4, out, 8);
    EXPECT_EQ(n, 5u);
    EXPECT_EQ(c.slots[out[0]].index, 1ull);
    // CollectFile returns every slot of the file in any state.
    EXPECT_EQ(pagecache::CoreCollectFile(c, 4, out, 8), 7u);
    EXPECT_EQ(pagecache::CoreCollectFile(c, 4, out, 2), 2u);
    EXPECT_EQ(pagecache::CoreCollectFile(c, 0, out, 8), 0u);
}

void TestPageCacheWritebackProtocol()
{
    Cache k;
    auto& c = k.core;
    const u32 s = pagecache::CoreInsert(c, 1, 0, 0x1000);
    u32 gen = 0;
    EXPECT_FALSE(pagecache::CoreBeginWriteback(c, s, &gen)); // clean: nothing to write
    pagecache::CoreMarkDirty(c, s);
    EXPECT_TRUE(pagecache::CoreBeginWriteback(c, s, &gen));
    // Dirty cleared BEFORE I/O, in-flight flag set; no second writer.
    EXPECT_EQ(c.slots[s].dirty, 0u);
    EXPECT_EQ(c.slots[s].writeback, 1u);
    EXPECT_FALSE(pagecache::CoreBeginWriteback(c, s, nullptr));
    // Success without re-dirty -> clean.
    EXPECT_TRUE(pagecache::CoreEndWriteback(c, s, gen, true));
    EXPECT_EQ(c.slots[s].dirty, 0u);
    EXPECT_EQ(c.slots[s].writeback, 0u);

    // Store lands while the write is in flight: stays dirty, not "clean".
    pagecache::CoreMarkDirty(c, s);
    EXPECT_TRUE(pagecache::CoreBeginWriteback(c, s, &gen));
    pagecache::CoreMarkDirty(c, s);
    EXPECT_FALSE(pagecache::CoreEndWriteback(c, s, gen, true));
    EXPECT_EQ(c.slots[s].dirty, 1u);
    EXPECT_EQ(c.slots[s].writeback, 0u);

    // I/O failure: page is dirty again (data not lost) and writable again.
    EXPECT_TRUE(pagecache::CoreBeginWriteback(c, s, &gen));
    EXPECT_EQ(c.slots[s].dirty, 0u);
    EXPECT_FALSE(pagecache::CoreEndWriteback(c, s, gen, false));
    EXPECT_EQ(c.slots[s].dirty, 1u);
    EXPECT_EQ(c.slots[s].writeback, 0u);
    // A dirty page is never an eviction victim even after the failure.
    EXPECT_EQ(pagecache::CorePickVictim(c, [](u64) { return false; }), pagecache::kNone);
    EXPECT_TRUE(pagecache::CoreBeginWriteback(c, s, &gen)); // retry works

    // End on a free slot is a harmless false.
    EXPECT_FALSE(pagecache::CoreEndWriteback(c, 5, 0, true));
    EXPECT_FALSE(pagecache::CoreBeginWriteback(c, 5, nullptr));
    EXPECT_FALSE(pagecache::CoreBeginWriteback(c, 1000, nullptr));
}

// ===========================================================================
// vvar / seqlock
// ===========================================================================

struct U128Ref
{
    static u64 MulShift(u64 a, u64 b, u32 sh)
    {
        __extension__ typedef unsigned __int128 U128; // -Wpedantic: __int128 is a GNU extension
        const U128 p = static_cast<U128>(a) * b;
        return static_cast<u64>(p >> sh);
    }
};

void TestVvarLayoutAndMath()
{
    EXPECT_EQ(sizeof(VvarData), 48u);
    EXPECT_EQ(kVvarSeqOffset, 0u);
    EXPECT_EQ(kVvarModeOffset, 4u);
    EXPECT_EQ(kVvarTscBaseOffset, 8u);
    EXPECT_EQ(kVvarMonoBaseOffset, 16u);
    EXPECT_EQ(kVvarRealBaseOffset, 24u);
    EXPECT_EQ(kVvarMultOffset, 32u);
    EXPECT_EQ(kVvarShiftOffset, 40u);

    // MulShift vs a native 128-bit reference, edge and random operands.
    const u64 edges[] = {0, 1, 2, 0xFFFFFFFFull, 0x100000000ull, 0xFFFFFFFFFFFFFFFFull, 0x8000000000000000ull,
                         1'000'000'000ull << 32};
    for (u64 a : edges)
        for (u64 b : edges)
            for (u32 sh : {0u, 1u, 31u, 32u, 33u, 63u})
                EXPECT_EQ(vvar_detail::MulShift(a, b, sh), U128Ref::MulShift(a, b, sh));
    std::mt19937_64 rng(12345);
    for (int i = 0; i < 20000; ++i)
    {
        const u64 a = rng();
        const u64 b = rng();
        const u32 sh = static_cast<u32>(rng() % 64);
        EXPECT_EQ(vvar_detail::MulShift(a, b, sh), U128Ref::MulShift(a, b, sh));
    }

    // ComputeMultShift: mult = floor(1e9 * 2^32 / hz), shift 32.
    u64 m = 0;
    u32 sh = 0;
    EXPECT_TRUE(vvar_detail::ComputeMultShift(1'000'000'000ull, &m, &sh));
    EXPECT_EQ(m, 1ull << 32); // 1 GHz: exactly 1 ns / cycle
    EXPECT_EQ(sh, 32u);
    EXPECT_TRUE(vvar_detail::ComputeMultShift(3'000'000'000ull, &m, &sh));
    EXPECT_EQ(m, (1'000'000'000ull << 32) / 3'000'000'000ull);
    EXPECT_EQ(vvar_detail::MulShift(3'000'000'000ull, m, sh), 999'999'999ull); // 1 s of cycles, floor error < 1 ns
    EXPECT_TRUE(vvar_detail::ComputeMultShift(1, &m, &sh));
    EXPECT_EQ(m, 1'000'000'000ull << 32);
    EXPECT_FALSE(vvar_detail::ComputeMultShift(0, &m, &sh));
    EXPECT_FALSE(vvar_detail::ComputeMultShift(5, nullptr, &sh));
    EXPECT_FALSE(vvar_detail::ComputeMultShift(5, &m, nullptr));
    EXPECT_FALSE(vvar_detail::ComputeMultShift((1'000'000'000ull << 32) + 1, &m, &sh)); // mult would be 0
    EXPECT_TRUE(vvar_detail::ComputeMultShift(1'000'000'000ull << 32, &m, &sh));
    EXPECT_EQ(m, 1ull);

    // NsAt: base + scaled delta, clamped when tsc < tsc_base.
    VvarData v{};
    v.mode = kVvarModeTsc;
    v.tsc_base = 1000;
    v.mono_ns_base = 5'000;
    v.real_ns_base = 9'000;
    v.mult = 1ull << 32;
    v.shift = 32;
    EXPECT_EQ(vvar_detail::NsAt(v, 1000, false), 5'000ull);
    EXPECT_EQ(vvar_detail::NsAt(v, 1500, false), 5'500ull);
    EXPECT_EQ(vvar_detail::NsAt(v, 1500, true), 9'500ull);
    EXPECT_EQ(vvar_detail::NsAt(v, 10, false), 5'000ull); // skew clamp
    EXPECT_EQ(vvar_detail::NsAt(v, 10, true), 9'000ull);
}

VvarData MakeVvar(u64 tsc_base, u64 mono, u64 real, u32 mode = kVvarModeTsc)
{
    VvarData v{};
    v.mode = mode;
    v.tsc_base = tsc_base;
    v.mono_ns_base = mono;
    v.real_ns_base = real;
    v.mult = 1ull << 32;
    v.shift = 32;
    return v;
}

void TestSeqReadStableAndModeSyscall()
{
    VvarData v = MakeVvar(100, 1000, 2000);
    u32 seq = 4;
    u64 ns = 0;
    u32 retries = 99;
    bool ok = vvar_detail::SeqRead([&] { return seq; }, [&] { return v; }, [] { return u64{150}; }, false, &ns, &retries);
    EXPECT_TRUE(ok);
    EXPECT_EQ(ns, 1050ull);
    EXPECT_EQ(retries, 0u);
    ok = vvar_detail::SeqRead([&] { return seq; }, [&] { return v; }, [] { return u64{150}; }, true, &ns, nullptr);
    EXPECT_TRUE(ok);
    EXPECT_EQ(ns, 2050ull);
    // mode == 0: returns false and leaves *out_ns alone.
    v.mode = kVvarModeSyscall;
    ns = 0xDEAD;
    ok = vvar_detail::SeqRead([&] { return seq; }, [&] { return v; }, [] { return u64{150}; }, false, &ns, &retries);
    EXPECT_FALSE(ok);
    EXPECT_EQ(ns, 0xDEADull);
}

void TestSeqReadRetriesWhileSequenceOdd()
{
    // Writer is mid-update for the first 3 loads (odd), then finishes.
    VvarData v = MakeVvar(100, 1000, 2000);
    u32 loads = 0;
    u32 snapshots = 0;
    u64 ns = 0;
    u32 retries = 0;
    const bool ok = vvar_detail::SeqRead(
        [&]() -> u32
        {
            ++loads;
            return loads <= 3 ? 7u : 8u;
        },
        [&]
        {
            ++snapshots;
            return v;
        },
        [] { return u64{100}; }, false, &ns, &retries);
    EXPECT_TRUE(ok);
    EXPECT_EQ(retries, 3u);
    EXPECT_EQ(snapshots, 1u); // never snapshots while odd
    EXPECT_EQ(ns, 1000ull);
}

void TestSeqReadRetriesWhenSequenceChangesDuringRead()
{
    // Deterministic concurrent writer: while the reader is inside its
    // snapshot, the writer publishes a complete new generation (seq 2 -> 4).
    // The reader copied the OLD data, so accepting it would return a stale /
    // torn value; it must see seq changed and retry onto the new data.
    VvarData v = MakeVvar(100, 1000, 2000);
    u32 seq = 2;
    int snapshot_calls = 0;
    u64 ns = 0;
    u32 retries = 0;
    const bool ok = vvar_detail::SeqRead(
        [&] { return seq; },
        [&]
        {
            const VvarData copy = v; // reader's (soon stale) view
            if (snapshot_calls++ == 0)
            {
                ++seq; // writer enters (odd)
                v = MakeVvar(500, 7000, 8000);
                ++seq; // writer leaves (4)
            }
            return copy;
        },
        [] { return u64{500}; }, false, &ns, &retries);
    EXPECT_TRUE(ok);
    EXPECT_EQ(retries, 1u);
    EXPECT_EQ(snapshot_calls, 2);
    EXPECT_EQ(ns, 7000ull); // new generation, delta 0 from tsc_base 500

    // Writer caught mid-write at the re-check: seq goes 6 -> 7 during the
    // snapshot, and only finishes (8) after the reader has polled it odd.
    VvarData v2 = MakeVvar(100, 1000, 2000);
    u32 seq2 = 6;
    int calls2 = 0;
    int odd_polls = 0;
    retries = 0;
    const bool ok2 = vvar_detail::SeqRead(
        [&]() -> u32
        {
            if ((seq2 & 1u) != 0 && ++odd_polls == 2)
                ++seq2; // writer finishes (8)
            return seq2;
        },
        [&]
        {
            const VvarData copy = v2;
            if (calls2++ == 0)
            {
                ++seq2; // writer started (7)
                v2.mono_ns_base = 123456;
            }
            return copy;
        },
        [] { return u64{100}; }, false, &ns, &retries);
    EXPECT_TRUE(ok2);
    EXPECT_EQ(retries, 1u); // re-check saw 7 (odd poll 1); next begin poll 2 completes the write
    EXPECT_EQ(calls2, 2);
    EXPECT_EQ(ns, 123456ull);
}

// --- real two-thread stress -------------------------------------------------

struct AtomicVvar
{
    std::atomic<u32> seq{0};
    std::atomic<u32> mode{kVvarModeTsc};
    std::atomic<u64> tsc_base{0};
    std::atomic<u64> mono{0};
    std::atomic<u64> real{0};
    std::atomic<u64> mult{1ull << 32};
    std::atomic<u32> shift{32};
};

void TestSeqlockThreadStress()
{
    // Generation k publishes tsc_base=k, mono=k*7, real=k*13. A reader that
    // accepts a snapshot mixing two generations breaks that relation. All
    // shared words are seq_cst atomics, so this is data-race-free for TSan
    // while still exercising the reader's retry logic.
    AtomicVvar vv;
    std::atomic<bool> stop{false};
    std::atomic<u64> torn{0};
    std::atomic<u64> total_reads{0};
    std::atomic<u64> total_retries{0};

    std::thread writer(
        [&]
        {
            u64 k = 0;
            while (!stop.load())
            {
                ++k;
                vv.seq.fetch_add(1); // odd
                vv.tsc_base.store(k);
                vv.mono.store(k * 7);
                vv.real.store(k * 13);
                vv.seq.fetch_add(1); // even
                if ((k & 0xFFu) == 0)
                    std::this_thread::yield();
            }
        });

    constexpr int kReaders = 2;
    constexpr int kReadsEach = 100000;
    std::vector<std::thread> readers;
    for (int r = 0; r < kReaders; ++r)
    {
        readers.emplace_back(
            [&]
            {
                for (int i = 0; i < kReadsEach; ++i)
                {
                    VvarData seen{};
                    u64 ns = 0;
                    u32 retries = 0;
                    const bool ok = vvar_detail::SeqRead(
                        [&] { return vv.seq.load(); },
                        [&]
                        {
                            VvarData d{};
                            d.mode = vv.mode.load();
                            d.tsc_base = vv.tsc_base.load();
                            d.mono_ns_base = vv.mono.load();
                            d.real_ns_base = vv.real.load();
                            d.mult = vv.mult.load();
                            d.shift = vv.shift.load();
                            seen = d;
                            return d;
                        },
                        [] { return u64{0}; }, false, &ns, &retries);
                    total_reads.fetch_add(1);
                    total_retries.fetch_add(retries);
                    // delta clamps to 0 (tsc 0 <= base), so ns == mono base.
                    if (!ok || seen.mono_ns_base != seen.tsc_base * 7 || seen.real_ns_base != seen.tsc_base * 13 ||
                        ns != seen.mono_ns_base)
                        torn.fetch_add(1);
                }
            });
    }
    for (auto& t : readers)
        t.join();
    stop.store(true);
    writer.join();
    EXPECT_EQ(torn.load(), 0ull);
    EXPECT_EQ(total_reads.load(), static_cast<u64>(kReaders) * kReadsEach);
    // total_retries is informational: it depends on scheduling.
    std::printf("seqlock stress: %llu reads, %llu retries\n", static_cast<unsigned long long>(total_reads.load()),
                static_cast<unsigned long long>(total_retries.load()));
}

// ===========================================================================
// vDSO ELF image
// ===========================================================================

#ifdef DUETOS_LINUX_VDSO_HEADER

struct Img
{
    const unsigned char* d;
    std::size_t n;
    bool ok(u64 off, u64 len) const { return off <= n && len <= n - off; }
    template <typename T> T Get(u64 off) const
    {
        T v{};
        if (ok(off, sizeof(T)))
            std::memcpy(&v, d + off, sizeof(T));
        else
            EXPECT_TRUE(false); // out-of-bounds read of the image
        return v;
    }
    const char* Str(u64 off) const
    {
        if (off >= n)
        {
            EXPECT_TRUE(false);
            return "";
        }
        return reinterpret_cast<const char*>(d + off);
    }
};

u32 ElfHash(const char* s)
{
    u32 h = 0;
    for (; *s; ++s)
    {
        h = (h << 4) + static_cast<unsigned char>(*s);
        const u32 g = h & 0xF0000000u;
        if (g)
            h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

void TestVdsoElfImage()
{
    namespace gen = duetos::subsystems::linux::vdso::generated;
    const Img im{gen::kBinLinuxVdsoBytes, sizeof(gen::kBinLinuxVdsoBytes)};
    EXPECT_EQ(gen::kBinLinuxVdsoBytes_len, static_cast<unsigned long long>(im.n));
    EXPECT_TRUE(im.n > 64 && im.n <= 4096); // one page

    // ELF header (System V gABI / x86-64 psABI).
    EXPECT_EQ(im.Get<u8>(0), u8{0x7F});
    EXPECT_EQ(im.Get<u8>(1), u8{'E'});
    EXPECT_EQ(im.Get<u8>(2), u8{'L'});
    EXPECT_EQ(im.Get<u8>(3), u8{'F'});
    EXPECT_EQ(im.Get<u8>(4), u8{2}); // ELFCLASS64
    EXPECT_EQ(im.Get<u8>(5), u8{1}); // little endian
    EXPECT_EQ(im.Get<u16>(16), u16{3});  // ET_DYN
    EXPECT_EQ(im.Get<u16>(18), u16{62}); // EM_X86_64
    const u64 phoff = im.Get<u64>(32);
    const u16 phentsize = im.Get<u16>(54);
    const u16 phnum = im.Get<u16>(56);
    EXPECT_EQ(phentsize, u16{56});

    u32 loads = 0, dyns = 0;
    u64 dyn_off = 0, dyn_size = 0;
    for (u16 i = 0; i < phnum; ++i)
    {
        const u64 p = phoff + static_cast<u64>(i) * phentsize;
        const u32 type = im.Get<u32>(p);
        const u32 flags = im.Get<u32>(p + 4);
        const u64 off = im.Get<u64>(p + 8);
        const u64 vaddr = im.Get<u64>(p + 16);
        const u64 filesz = im.Get<u64>(p + 32);
        const u64 memsz = im.Get<u64>(p + 40);
        if (type == 1) // PT_LOAD
        {
            ++loads;
            EXPECT_EQ(off, 0ull);
            EXPECT_EQ(vaddr, 0ull);
            EXPECT_EQ(flags & 2u, 0u); // never writable
            EXPECT_TRUE(filesz <= im.n && memsz >= filesz && memsz <= 4096);
        }
        if (type == 2) // PT_DYNAMIC
        {
            ++dyns;
            dyn_off = vaddr;
            dyn_size = filesz;
        }
    }
    EXPECT_EQ(loads, 1u);
    EXPECT_EQ(dyns, 1u);

    u64 hash = 0, strtab = 0, symtab = 0, versym = 0, verdef = 0, verdefnum = 0, gnu_hash = 0;
    bool bad_reloc = false;
    for (u64 o = dyn_off; o + 16 <= dyn_off + dyn_size; o += 16)
    {
        const std::int64_t tag = im.Get<std::int64_t>(o);
        const u64 val = im.Get<u64>(o + 8);
        if (tag == 0)
            break; // DT_NULL
        switch (tag)
        {
        case 4: hash = val; break;
        case 5: strtab = val; break;
        case 6: symtab = val; break;
        case 0x6ffffff0: versym = val; break;
        case 0x6ffffffc: verdef = val; break;
        case 0x6ffffffd: verdefnum = val; break;
        case 0x6ffffef5: gnu_hash = val; break;
        case 7: case 8: case 17: case 18: case 23: case 22: case 36: // RELA RELASZ REL RELSZ JMPREL TEXTREL RELR
            bad_reloc = true;
            break;
        default: break;
        }
    }
    EXPECT_FALSE(bad_reloc); // no relocations, no DT_TEXTREL
    EXPECT_TRUE(hash != 0 && strtab != 0 && symtab != 0 && versym != 0 && verdef != 0 && gnu_hash != 0);
    EXPECT_TRUE(verdefnum >= 1);

    // Version definitions: find the index of LINUX_2.6.
    u16 linux26 = 0;
    {
        u64 vd = verdef;
        for (u64 i = 0; i < verdefnum; ++i)
        {
            const u16 ndx = im.Get<u16>(vd + 4);
            const u32 aux = im.Get<u32>(vd + 12);
            const u32 name = im.Get<u32>(vd + aux);
            const u32 vhash = im.Get<u32>(vd + 8);
            const char* nm = im.Str(strtab + name);
            if (std::strcmp(nm, "LINUX_2.6") == 0)
            {
                linux26 = ndx;
                EXPECT_EQ(vhash, ElfHash("LINUX_2.6"));
            }
            const u32 next = im.Get<u32>(vd + 16);
            if (next == 0)
                break;
            vd += next;
        }
    }
    EXPECT_TRUE(linux26 >= 2); // 0 local, 1 global are reserved

    // Symbols through the SysV hash table: nchain = number of symbols.
    const u32 nbucket = im.Get<u32>(hash);
    const u32 nchain = im.Get<u32>(hash + 4);
    EXPECT_TRUE(nbucket > 0 && nchain > 0);

    struct Want
    {
        const char* name;
        unsigned long off;
    };
    const Want wants[] = {
        {"__vdso_clock_gettime", gen::kOffLinuxVdsoClockGettime},
        {"__vdso_gettimeofday", gen::kOffLinuxVdsoGettimeofday},
        {"__vdso_time", gen::kOffLinuxVdsoTime},
        {"__vdso_getcpu", gen::kOffLinuxVdsoGetcpu},
        {"__kernel_rt_sigreturn", gen::kOffLinuxVdsoRtSigreturn},
    };
    for (const Want& w : wants)
    {
        // Hash-table lookup (what musl / glibc do).
        u32 sym = im.Get<u32>(hash + 8 + 4ull * (ElfHash(w.name) % nbucket));
        u64 found = 0;
        for (u32 guard = 0; sym != 0 && guard <= nchain; ++guard)
        {
            if (sym >= nchain)
            {
                EXPECT_TRUE(false);
                break;
            }
            const u64 s = symtab + 24ull * sym;
            if (std::strcmp(im.Str(strtab + im.Get<u32>(s)), w.name) == 0)
            {
                found = s;
                break;
            }
            sym = im.Get<u32>(hash + 8 + 4ull * nbucket + 4ull * sym);
        }
        EXPECT_TRUE(found != 0);
        if (found == 0)
            continue;
        const u8 info = im.Get<u8>(found + 4);
        EXPECT_EQ(info >> 4, u8{1});    // STB_GLOBAL
        EXPECT_EQ(info & 0xFu, u8{2});  // STT_FUNC
        EXPECT_NE(im.Get<u16>(found + 6), u16{0}); // defined (not SHN_UNDEF)
        const u64 value = im.Get<u64>(found + 8);
        EXPECT_EQ(value, static_cast<u64>(w.off)); // image linked at 0
        EXPECT_TRUE(value < im.n);
        const u32 symidx = static_cast<u32>((found - symtab) / 24);
        EXPECT_EQ(static_cast<u16>(im.Get<u16>(versym + 2ull * symidx) & 0x7FFFu), linux26);
    }
}

#endif // DUETOS_LINUX_VDSO_HEADER

} // namespace

int main()
{
    TestCowForkMarksBothSidesReadOnlyCow();
    TestCowForkThenParentWrite();
    TestCowForkThenChildWriteThenParentReuses();
    TestCowMunmapDropsSharerSoSurvivorReuses();
    TestCowThreeWayShareAndSpurious();
    TestCowNotCowFaults();
    TestCowSharedPagesStayWritableAndShared();
    TestCowDontForkAndWipeOnFork();
    TestCowDeepCopyAndReadOnly();
    TestCowProtectAndJitHelpers();

    TestPageCacheInitValidation();
    TestPageCacheLookupInsertRemove();
    TestPageCacheCapacityFull();
    TestPageCacheBackwardShiftWrapAround();
    TestPageCacheRandomAgainstReferenceModel();
    TestPageCacheLruEvictionSkipsDirtyMappedInflight();
    TestPageCacheCollectDirtyAscendingOrder();
    TestPageCacheWritebackProtocol();

    TestVvarLayoutAndMath();
    TestSeqReadStableAndModeSyscall();
    TestSeqReadRetriesWhileSequenceOdd();
    TestSeqReadRetriesWhenSequenceChangesDuringRead();
    TestSeqlockThreadStress();

#ifdef DUETOS_LINUX_VDSO_HEADER
    TestVdsoElfImage();
#else
    std::printf("NOTE: DUETOS_LINUX_VDSO_HEADER not defined; vDSO ELF section not compiled\n");
#endif

    return ::duetos_host_test::finish_main("mm_cow_pagecache_vdso");
}
