// Hosted test, lane L10 (linux-fs-syscalls), item memfd-seals: the stateful
// memfd pool in kernel/subsystems/linux/extra_syscalls.cpp, compiled verbatim
// via host_kernel_function with fake frames, heap, spinlock, process
// refcounts and address-space borrowed-map calls. The pool / claim records and
// constants below mirror the anonymous-namespace definitions there.
//
//  - create without MFD_ALLOW_SEALING: F_GET_SEALS == F_SEAL_SEAL, add -EPERM
//  - F_SEAL_WRITE refuses write (size unchanged) but not ftruncate; GROW /
//    SHRINK refuse the resize; F_SEAL_GROW makes a write past EOF -EPERM
//  - a writable MAP_SHARED claim makes F_SEAL_WRITE -EBUSY until unmapped; a
//    sealed memfd refuses a writable map and records deny_write on a read-only
//    one (the mprotect hook)
//  - a dead mapper's claim does not wedge F_SEAL_WRITE (reaper)
//  - fork duplicates the claims (parent munmap still leaves -EBUSY); a full
//    claim table fails the inherit without copying anything

#include "host_test_helper.h"

#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/linux/memfd_seal_rules.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace
{
using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

int g_failures = 0;

#define CHECK(cond)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                       \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

constexpr u32 kFakeFrames = 16;
constexpr duetos::mm::PhysAddr kFakeFrameBase = 0x100000;
alignas(4096) u8 g_frame_bytes[kFakeFrames][4096];
bool g_frame_used[kFakeFrames] = {};

struct FakePteEntry
{
    bool in_use;
    const duetos::mm::AddressSpace* as;
    u64 va;
    duetos::mm::PhysAddr phys;
    u64 flags;
};
constexpr u32 kFakePteCap = 64;
FakePteEntry g_fake_ptes[kFakePteCap] = {};

bool g_lock_held = false;
u32 g_io_guard_depth = 0;
u32 g_ofd_status_flags = 2; // O_RDWR
bool g_ofd_guard_fail = false;
duetos::core::Process* g_exited_proc = nullptr;
u32 g_proc_retains = 0;
u32 g_proc_releases = 0;
u32 g_borrowed_maps = 0;
u32 g_borrowed_unmaps = 0;
bool g_fail_next_unmap = false;
bool g_range_busy = false;
i32 g_fail_map_after = -1; // >= 0: fail AddressSpaceMapBorrowedRange when decremented to 0
char g_as_dummy_a[16];
char g_as_dummy_b[16];

FakePteEntry* FindFakePte(const duetos::mm::AddressSpace* as, u64 va)
{
    for (u32 i = 0; i < kFakePteCap; ++i)
    {
        if (g_fake_ptes[i].in_use && g_fake_ptes[i].as == as && g_fake_ptes[i].va == va)
            return &g_fake_ptes[i];
    }
    return nullptr;
}

u32 CountFakePtes(const duetos::mm::AddressSpace* as)
{
    u32 n = 0;
    for (u32 i = 0; i < kFakePteCap; ++i)
        if (g_fake_ptes[i].in_use && g_fake_ptes[i].as == as)
            ++n;
    return n;
}

} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    CHECK(!g_lock_held);
    g_lock_held = true;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    CHECK(g_lock_held);
    g_lock_held = false;
}
} // namespace duetos::sync

namespace duetos::core
{
ProcessLifecycleState ProcessLifecycleLoad(const Process* p)
{
    return p == g_exited_proc ? ProcessLifecycleState::Exited : ProcessLifecycleState::Published;
}
void ProcessRetain(Process*)
{
    CHECK(!g_lock_held);
    ++g_proc_retains;
}
void ProcessRelease(Process*)
{
    CHECK(!g_lock_held);
    ++g_proc_releases;
}
bool LinuxFdIoGuardEnter(const LinuxFdAcquired*, LinuxFdIoGuard* guard)
{
    if (g_ofd_guard_fail)
        return false;
    *guard = {};
    ++g_io_guard_depth;
    return true;
}
bool LinuxFdIoGuardGetStatusFlags(const LinuxFdIoGuard*, u32* flags_out)
{
    if (flags_out != nullptr)
        *flags_out = g_ofd_status_flags;
    return true;
}
void LinuxFdIoGuardExit(LinuxFdIoGuard*)
{
    CHECK(g_io_guard_depth > 0);
    --g_io_guard_depth;
}
} // namespace duetos::core

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(bytes);
}
void KFree(void* ptr)
{
    std::free(ptr);
}
core::Result<PhysAddr> AllocateFrame()
{
    for (u32 i = 0; i < kFakeFrames; ++i)
    {
        if (!g_frame_used[i])
        {
            g_frame_used[i] = true;
            std::memset(g_frame_bytes[i], 0xA5, sizeof(g_frame_bytes[i]));
            return core::Result<PhysAddr>(kFakeFrameBase + PhysAddr(i) * 4096);
        }
    }
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeFrame(PhysAddr frame)
{
    g_frame_used[(frame - kFakeFrameBase) / 4096] = false;
}
void* PhysToVirt(PhysAddr phys)
{
    return g_frame_bytes[(phys - kFakeFrameBase) / 4096];
}
bool AddressSpaceMapBorrowedRange(AddressSpace* as, u64 virt, const PhysAddr* frames, u64 count, u64 flags)
{
    CHECK(!g_lock_held);
    ++g_borrowed_maps;
    if (g_fail_map_after == 0)
        return false;
    if (g_fail_map_after > 0)
        --g_fail_map_after;
    for (u64 i = 0; i < count; ++i)
    {
        if (FindFakePte(as, virt + i * 4096ULL) != nullptr)
            return false;
    }
    for (u64 i = 0; i < count; ++i)
    {
        FakePteEntry* slot = nullptr;
        for (u32 s = 0; s < kFakePteCap; ++s)
        {
            if (!g_fake_ptes[s].in_use)
            {
                slot = &g_fake_ptes[s];
                break;
            }
        }
        if (slot == nullptr)
            return false;
        slot->in_use = true;
        slot->as = as;
        slot->va = virt + i * 4096ULL;
        slot->phys = frames[i];
        slot->flags = UserPteStickyFlagsForMap(flags) | kPagePresent;
    }
    return true;
}
bool AddressSpaceUnmapBorrowedRangeExpected(AddressSpace* as, u64 virt, const PhysAddr* expected_frames, u64 count)
{
    CHECK(!g_lock_held);
    ++g_borrowed_unmaps;
    if (g_fail_next_unmap)
        return false;
    for (u64 i = 0; i < count; ++i)
    {
        FakePteEntry* e = FindFakePte(as, virt + i * 4096ULL);
        if (e == nullptr || e->phys != expected_frames[i])
            return false;
    }
    for (u64 i = 0; i < count; ++i)
    {
        FakePteEntry* e = FindFakePte(as, virt + i * 4096ULL);
        *e = FakePteEntry{};
    }
    return true;
}
bool AddressSpaceProtectBorrowedRangeExpected(AddressSpace* as, u64 virt, const PhysAddr* expected_frames, u64 count,
                                              u64 new_flags)
{
    CHECK(!g_lock_held);
    for (u64 i = 0; i < count; ++i)
    {
        FakePteEntry* e = FindFakePte(as, virt + i * 4096ULL);
        if (e == nullptr || e->phys != expected_frames[i])
            return false;
        if (UserProtectGrantsExecOnEverWritable(e->flags, new_flags))
            return false;
    }
    for (u64 i = 0; i < count; ++i)
    {
        FakePteEntry* e = FindFakePte(as, virt + i * 4096ULL);
        e->flags = UserPteMergedFlagsForProtect(e->flags, new_flags) | kPagePresent;
    }
    return true;
}
bool AddressSpaceRangeBusyForBorrowedOp(AddressSpace*, u64, u64)
{
    return g_range_busy;
}
u64 AddressSpaceProbePteRaw(const AddressSpace* as, u64 virt)
{
    FakePteEntry* e = FindFakePte(as, virt);
    if (e == nullptr)
        return 0;
    return e->phys | e->flags;
}
bool AddressSpaceUnmapBorrowedPage(AddressSpace* as, u64 virt)
{
    FakePteEntry* e = FindFakePte(as, virt);
    if (e == nullptr)
        return false;
    *e = FakePteEntry{};
    return true;
}
} // namespace duetos::mm

namespace duetos::subsystems::linux::internal
{
bool LinuxIsRangeSealed(u64, u64, u64)
{
    return false;
}

namespace
{
constexpr u32 kMemfdPoolCap = 4;
constexpr u32 kMemfdMaxPages = 1024;
constexpr u32 kMemfdMapCap = 4;
constexpr u64 kPage = 4096ull;

struct Memfd
{
    bool in_use;
    u8 _pad[3];
    u32 refs;
    u32 page_count;
    u32 map_count;
    u32 seals;
    u32 maywrite_maps;
    u64 size_bytes;
    mm::PhysAddr* frames;
    char name[32];
};

struct MemfdSharedMap
{
    bool in_use;
    bool publishing;
    bool deny_write;
    u8 _pad[1];
    u32 memfd_idx;
    u32 page_offset;
    u32 page_count;
    u64 base_va;
    u64 pte_flags;
    core::Process* owner;
};

Memfd g_memfd_pool[kMemfdPoolCap];
MemfdSharedMap g_memfd_maps[kMemfdMapCap];
sync::SpinLock g_memfd_lock{};

#include "l10_memfd_reap.inc"
#include "l10_memfd_alloc.inc"
#include "l10_memfd_pages.inc"
} // namespace

#include "l10_memfd_retain.inc"
#include "l10_memfd_release.inc"
#include "l10_memfd_size.inc"
#include "l10_memfd_ensure_cap.inc"
#include "l10_memfd_resize.inc"
#include "l10_memfd_read.inc"
#include "l10_memfd_write.inc"
#include "l10_memfd_reserve_map.inc"
#include "l10_memfd_abort_map.inc"
#include "l10_memfd_commit_map.inc"
#include "l10_memfd_map.inc"
#include "l10_memfd_unmap_split.inc"
#include "l10_memfd_unmap.inc"
#include "l10_memfd_allow.inc"
#include "l10_memfd_add.inc"
#include "l10_memfd_get.inc"
#include "l10_memfd_denies.inc"
#include "l10_memfd_overlaps.inc"
#include "l10_memfd_has_borrowed.inc"
#include "l10_memfd_has_busy.inc"
#include "l10_memfd_protect.inc"
#include "l10_memfd_teardown.inc"
#include "l10_memfd_drop_after_as.inc"
#include "l10_memfd_inherit.inc"
#include "l10_fcntl_handle_seals.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos::subsystems::linux::internal;
namespace mm = duetos::mm;
namespace core = duetos::core;

constexpr u64 kRw = mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;
constexpr u64 kRo = mm::kPagePresent | mm::kPageUser | mm::kPageNoExecute;
constexpr u64 kRx = mm::kPagePresent | mm::kPageUser;

core::Process g_proc_a{};
core::Process g_proc_b{};

void ResetWorld()
{
    for (u32 i = 0; i < kFakeFrames; ++i)
        g_frame_used[i] = false;
    std::memset(g_fake_ptes, 0, sizeof(g_fake_ptes));
    std::memset(g_memfd_pool, 0, sizeof(g_memfd_pool));
    std::memset(g_memfd_maps, 0, sizeof(g_memfd_maps));
    g_lock_held = false;
    g_io_guard_depth = 0;
    g_ofd_status_flags = 2;
    g_ofd_guard_fail = false;
    g_exited_proc = nullptr;
    g_fail_next_unmap = false;
    g_range_busy = false;
    g_fail_map_after = -1;
    g_proc_a.as = reinterpret_cast<mm::AddressSpace*>(g_as_dummy_a);
    g_proc_b.as = reinterpret_cast<mm::AddressSpace*>(g_as_dummy_b);
}

u32 NewMemfd(bool allow_sealing)
{
    const i32 idx = MemfdAlloc("seal-test", 1);
    CHECK(idx >= 0);
    if (idx >= 0 && allow_sealing)
        MemfdAllowSealing(static_cast<u32>(idx));
    return idx < 0 ? 0u : static_cast<u32>(idx);
}

void TestNoAllowSealing()
{
    ResetWorld();
    const u32 idx = NewMemfd(false);
    CHECK(MemfdGetSeals(idx) == kFSealSeal);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == kEPERM);
    CHECK(MemfdGetSeals(idx) == kFSealSeal);
    MemfdRelease(idx);
}

void TestWriteSeal()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    CHECK(MemfdGetSeals(idx) == 0);
    const char data[10] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9'};
    CHECK(MemfdWrite(idx, 0, data, 10) == 10);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == 0);
    CHECK(MemfdGetSeals(idx) == kFSealWrite);
    CHECK(MemfdWrite(idx, 0, data, 10) == kEPERM); // pre-fix returned 10
    CHECK(MemfdSize(idx) == 10);
    char back[10] = {};
    CHECK(MemfdRead(idx, 0, back, 10) == 10 && std::memcmp(back, data, 10) == 0);
    // F_SEAL_WRITE alone does not block ftruncate.
    bool sealed = true;
    CHECK(MemfdResize(idx, 100, &sealed) && !sealed);
    CHECK(MemfdSize(idx) == 100);
    MemfdRelease(idx);
}

void TestGrowShrinkSeals()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    const char data[10] = {};
    CHECK(MemfdWrite(idx, 0, data, 10) == 10);
    CHECK(MemfdAddSeals(idx, kFSealGrow, true) == 0);
    bool sealed = false;
    CHECK(!MemfdResize(idx, 20, &sealed) && sealed);
    CHECK(MemfdSize(idx) == 10);
    CHECK(MemfdWrite(idx, 0, data, 10) == 10);        // in place
    CHECK(MemfdWrite(idx, 5, data, 3) == 3);          // in place, not at EOF
    CHECK(MemfdWrite(idx, 8, data, 10) == kEPERM);    // chunk extends the file
    CHECK(MemfdWrite(idx, 20000, data, 4) == kEPERM); // beyond the page: growth refused too
    CHECK(MemfdSize(idx) == 10);
    sealed = true;
    CHECK(MemfdResize(idx, 5, &sealed) && !sealed); // shrink still allowed
    CHECK(MemfdAddSeals(idx, kFSealShrink, true) == 0);
    sealed = false;
    CHECK(!MemfdResize(idx, 2, &sealed) && sealed);
    CHECK(MemfdSize(idx) == 5);
    MemfdRelease(idx);
}

void TestMapClaims()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    const char data[4] = {};
    CHECK(MemfdWrite(idx, 0, data, 4) == 4);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, kPage, 0, kRw) == 0);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == kMemfdEBUSY);
    CHECK(MemfdGetSeals(idx) == 0);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, kPage) == 1);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == 0);

    // Sealed: a writable shared map is refused, a read-only one records deny_write.
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x20000, kPage, 0, kRw) == kEPERM);
    CHECK(g_memfd_pool[idx].map_count == 0 && g_memfd_pool[idx].maywrite_maps == 0);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x20000, kPage, 0, kRo) == 0);
    CHECK(MemfdRangeDeniesWrite(&g_proc_a, 0x20000, kPage));
    CHECK(MemfdRangeDeniesWrite(&g_proc_a, 0x1F000, 2 * kPage)); // partial overlap
    CHECK(!MemfdRangeDeniesWrite(&g_proc_a, 0x21000, kPage));
    CHECK(!MemfdRangeDeniesWrite(&g_proc_b, 0x20000, kPage));
    CHECK(g_memfd_pool[idx].maywrite_maps == 0);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x20000, kPage) == 1);
    CHECK(!MemfdRangeDeniesWrite(&g_proc_a, 0x20000, kPage));
    MemfdRelease(idx);
}

void TestPreSealReadOnlyClaim()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    // A claim made before the seal is VM_MAYWRITE even when mapped PROT_READ.
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, kPage, 0, kRo) == 0);
    CHECK(!MemfdRangeDeniesWrite(&g_proc_a, 0x10000, kPage)); // mprotect stays allowed
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == kMemfdEBUSY);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, kPage) == 1);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == 0);
    MemfdRelease(idx);
}

void TestDeadOwnerReaped()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    CHECK(MemfdMapShared(&g_proc_b, idx, 0x10000, kPage, 0, kRw) == 0);
    CHECK(g_memfd_pool[idx].maywrite_maps == 1);
    g_exited_proc = &g_proc_b; // the mapper exited without munmap
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == 0);
    CHECK(g_memfd_pool[idx].maywrite_maps == 0 && g_memfd_pool[idx].map_count == 0);
    MemfdRelease(idx);
}

void TestForkInheritsClaims()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, kPage, 0, kRw) == 0);
    const u32 retains_before = g_proc_retains;
    CHECK(MemfdInheritClaimsForFork(&g_proc_a, &g_proc_b));
    CHECK(g_proc_retains == retains_before + 1);
    CHECK(g_memfd_pool[idx].maywrite_maps == 2 && g_memfd_pool[idx].map_count == 2);
    // Child MUST have real borrowed PTEs installed pointing to the same frame!
    const FakePteEntry* p_pte = FindFakePte(g_proc_a.as, 0x10000);
    const FakePteEntry* c_pte = FindFakePte(g_proc_b.as, 0x10000);
    CHECK(p_pte != nullptr && c_pte != nullptr);
    CHECK(p_pte != nullptr && c_pte != nullptr && p_pte->phys == c_pte->phys);
    CHECK(c_pte != nullptr && (c_pte->flags & mm::kPageWritable) != 0);
    // The parent unmaps its own copy; the child's inherited PTEs still write.
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, kPage) == 1);
    CHECK(FindFakePte(g_proc_a.as, 0x10000) == nullptr);
    CHECK(FindFakePte(g_proc_b.as, 0x10000) != nullptr);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == kMemfdEBUSY);
    CHECK(MemfdUnmapRange(&g_proc_b, 0x10000, kPage) == 1);
    CHECK(FindFakePte(g_proc_b.as, 0x10000) == nullptr);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == 0);
    MemfdRelease(idx);
}

void TestForkMidMapFailureIsAtomic()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, kPage, 0, kRw) == 0);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x20000, kPage, 0, kRo) == 0);
    const u32 retains_before = g_proc_retains;
    const u32 releases_before = g_proc_releases;
    const u32 refs_before = g_memfd_pool[idx].refs;
    g_fail_map_after = 1; // First child claim maps, second fails
    CHECK(!MemfdInheritClaimsForFork(&g_proc_a, &g_proc_b));
    g_fail_map_after = -1;
    // All child PTEs, claims, memfd refs, and process refs must roll back.
    CHECK(CountFakePtes(g_proc_b.as) == 0);
    CHECK(!MemfdHasBorrowedUserMappings(&g_proc_b));
    CHECK(g_memfd_pool[idx].map_count == 2 && g_memfd_pool[idx].maywrite_maps == 2);
    CHECK(g_memfd_pool[idx].refs == refs_before);
    CHECK((g_proc_retains - retains_before) == (g_proc_releases - releases_before));
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, 0x11000) == 2);
    MemfdRelease(idx);
}

void TestFailedUnmapPreservesClaimAndBlocksSeal()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, kPage, 0, kRw) == 0);
    const u32 refs_before = g_memfd_pool[idx].refs;
    const u32 releases_before = g_proc_releases;
    g_fail_next_unmap = true;
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, kPage) == kMemfdEBUSY);
    g_fail_next_unmap = false;
    // PTE, claim, refs, and maywrite_maps must remain live; F_SEAL_WRITE stays -EBUSY!
    CHECK(FindFakePte(g_proc_a.as, 0x10000) != nullptr);
    CHECK(MemfdHasBorrowedUserMappings(&g_proc_a));
    CHECK(g_memfd_pool[idx].map_count == 1 && g_memfd_pool[idx].maywrite_maps == 1);
    CHECK(g_memfd_pool[idx].refs == refs_before);
    CHECK(g_proc_releases == releases_before);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == kMemfdEBUSY);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, kPage) == 1);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == 0);
    MemfdRelease(idx);
}

void TestExecTeardownUnmapsAndReleasesClaims()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, kPage, 0, kRw) == 0);
    CHECK(MemfdHasBorrowedUserMappings(&g_proc_a));
    CHECK(!MemfdHasBusyMappings(&g_proc_a));
    g_range_busy = true;
    CHECK(MemfdHasBusyMappings(&g_proc_a));
    g_range_busy = false;
    // Failed teardown preserves everything.
    g_fail_next_unmap = true;
    CHECK(!MemfdTeardownProcessMappings(&g_proc_a));
    g_fail_next_unmap = false;
    CHECK(MemfdHasBorrowedUserMappings(&g_proc_a));
    CHECK(CountFakePtes(g_proc_a.as) == 1);
    // Clean teardown removes PTEs, clears claims, releases refs, unblocks F_SEAL_WRITE.
    CHECK(MemfdTeardownProcessMappings(&g_proc_a));
    CHECK(!MemfdHasBorrowedUserMappings(&g_proc_a));
    CHECK(CountFakePtes(g_proc_a.as) == 0);
    CHECK(g_memfd_pool[idx].map_count == 0 && g_memfd_pool[idx].maywrite_maps == 0);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == 0);
    MemfdRelease(idx);
}

void TestRejectedMapDoesNotGrowSizeAndEofMapPreservesSize()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    const char data[10] = {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'};
    CHECK(MemfdWrite(idx, 0, data, 10) == 10);
    // F_SEAL_GROW refuses backing-page growth on past-EOF MAP_SHARED (RO or RW).
    CHECK(MemfdAddSeals(idx, kFSealGrow, true) == 0);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, 2 * kPage, 0, kRo) == kEPERM);
    CHECK(MemfdSize(idx) == 10 && g_memfd_pool[idx].page_count == 1);
    // 1-page RO map within logical EOF still succeeds.
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, kPage, 0, kRo) == 0);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, kPage) == 1);
    MemfdRelease(idx);

    // Post-shrink + F_SEAL_GROW: truncated pages beyond logical EOF cannot be mapped.
    const u32 idx2 = NewMemfd(true);
    CHECK(MemfdResize(idx2, 2 * kPage));
    CHECK(g_memfd_pool[idx2].page_count == 2);
    CHECK(MemfdResize(idx2, 10));
    CHECK(MemfdSize(idx2) == 10 && g_memfd_pool[idx2].page_count == 2);
    CHECK(MemfdAddSeals(idx2, kFSealGrow, true) == 0);
    CHECK(MemfdMapShared(&g_proc_a, idx2, 0x10000, 2 * kPage, 0, kRo) == kEPERM);
    CHECK(MemfdMapShared(&g_proc_a, idx2, 0x10000, kPage, 0, kRo) == 0);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, kPage) == 1);
    MemfdRelease(idx2);

    // Write-sealed: neither writable map nor past-EOF RO map may grow backing pages.
    const u32 idx3 = NewMemfd(true);
    CHECK(MemfdWrite(idx3, 0, data, 10) == 10);
    CHECK(MemfdAddSeals(idx3, kFSealWrite, true) == 0);
    MemfdMapReservation res{};
    CHECK(MemfdReserveMapShared(&g_proc_a, idx3, 0x10000, 2 * kPage, 0, kRw, true, &res) == kEPERM);
    CHECK(!res.active);
    CHECK(MemfdMapShared(&g_proc_a, idx3, 0x10000, 2 * kPage, 0, kRw) == kEPERM);
    CHECK(MemfdMapShared(&g_proc_a, idx3, 0x10000, 2 * kPage, 0, kRo) == kEPERM);
    CHECK(MemfdSize(idx3) == 10 && g_memfd_pool[idx3].page_count == 1);
    CHECK(MemfdMapShared(&g_proc_a, idx3, 0x10000, kPage, 0, kRo) == 0);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, kPage) == 1);
    MemfdRelease(idx3);
}

void TestPartialMunmapTrimAndSplit()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    CHECK(MemfdResize(idx, 3 * kPage));
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, 3 * kPage, 0, kRw) == 0);
    CHECK(CountFakePtes(g_proc_a.as) == 3);
    // Punch middle page: splits into 2 claims with balanced map_count/maywrite_maps.
    CHECK(MemfdUnmapRange(&g_proc_a, 0x11000, kPage) == 1);
    CHECK(CountFakePtes(g_proc_a.as) == 2);
    CHECK(FindFakePte(g_proc_a.as, 0x10000) != nullptr);
    CHECK(FindFakePte(g_proc_a.as, 0x11000) == nullptr);
    CHECK(FindFakePte(g_proc_a.as, 0x12000) != nullptr);
    CHECK(g_memfd_pool[idx].map_count == 2 && g_memfd_pool[idx].maywrite_maps == 2);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == kMemfdEBUSY);
    // Unmap left and right individually.
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, kPage) == 1);
    CHECK(g_memfd_pool[idx].map_count == 1 && g_memfd_pool[idx].maywrite_maps == 1);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x12000, kPage) == 1);
    CHECK(g_memfd_pool[idx].map_count == 0 && g_memfd_pool[idx].maywrite_maps == 0);
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == 0);
    // Prefix and suffix trims on a 3-page read-only claim.
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x20000, 3 * kPage, 0, kRo) == 0);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x20000, kPage) == 1); // prefix trim
    CHECK(FindFakePte(g_proc_a.as, 0x20000) == nullptr && FindFakePte(g_proc_a.as, 0x21000) != nullptr);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x22000, kPage) == 1); // suffix trim
    CHECK(FindFakePte(g_proc_a.as, 0x22000) == nullptr && FindFakePte(g_proc_a.as, 0x21000) != nullptr);
    CHECK(g_memfd_pool[idx].map_count == 1);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x21000, kPage) == 1);
    CHECK(g_memfd_pool[idx].map_count == 0);
    MemfdRelease(idx);
}

void TestMemfdMprotectAndStickyWx()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    // Pre-seal RO claim keeps VM_MAYWRITE: upgrading to RW and back to RO succeeds.
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, kPage, 0, kRo) == 0);
    CHECK(MemfdProtectPage(&g_proc_a, 0x10000, kRw) == 1);
    CHECK((FindFakePte(g_proc_a.as, 0x10000)->flags & mm::kPageWritable) != 0);
    CHECK(MemfdProtectPage(&g_proc_a, 0x10000, kRo) == 1);
    CHECK((FindFakePte(g_proc_a.as, 0x10000)->flags & mm::kPageWritable) == 0);
    // RO downgrade preserves VM_MAYWRITE: F_SEAL_WRITE must remain -EBUSY until unmapped.
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == kMemfdEBUSY);
    // Sticky W^X: ever-writable page cannot become executable.
    CHECK(MemfdProtectPage(&g_proc_a, 0x10000, kRx) == kEACCES);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, kPage) == 1);
    // Post-seal RO claim denies PROT_WRITE (-EACCES).
    CHECK(MemfdAddSeals(idx, kFSealWrite, true) == 0);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x20000, kPage, 0, kRo) == 0);
    CHECK(MemfdProtectPage(&g_proc_a, 0x20000, kRw) == kEACCES);
    CHECK((FindFakePte(g_proc_a.as, 0x20000)->flags & mm::kPageWritable) == 0);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x20000, kPage) == 1);
    MemfdRelease(idx);
}

void TestGrowSealPageBoundaryShortWrite()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    static u8 buf[5000];
    std::memset(buf, 0x5A, sizeof(buf));
    // Fill exactly 1 page (page_count == 1, size_bytes == 4096), seal F_SEAL_GROW.
    CHECK(MemfdWrite(idx, 0, buf, kPage) == static_cast<i64>(kPage));
    CHECK(g_memfd_pool[idx].page_count == 1 && MemfdSize(idx) == kPage);
    CHECK(MemfdAddSeals(idx, kFSealGrow, true) == 0);
    // Writing 5000 bytes from offset 0 spans page 0 (inside EOF) + page 1 (past EOF):
    // must commit the 4096-byte prefix short write without failing wholesale or growing.
    std::memset(buf, 0x7B, sizeof(buf));
    CHECK(MemfdWrite(idx, 0, buf, 5000) == static_cast<i64>(kPage));
    CHECK(MemfdSize(idx) == kPage && g_memfd_pool[idx].page_count == 1);
    u8 back[4] = {};
    CHECK(MemfdRead(idx, 0, back, 4) == 4 && back[0] == 0x7B && back[3] == 0x7B);
    MemfdRelease(idx);
}

void TestForkTableFull()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    // 3 parent claims + 1 free slot: the 3 copies do not fit, nothing is copied.
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, kPage, 0, kRw) == 0);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x20000, kPage, 0, kRw) == 0);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x30000, kPage, 0, kRw) == 0);
    const u32 maywrite = g_memfd_pool[idx].maywrite_maps;
    const u32 retains_before = g_proc_retains;
    CHECK(!MemfdInheritClaimsForFork(&g_proc_a, &g_proc_b));
    CHECK(g_memfd_pool[idx].maywrite_maps == maywrite);
    CHECK(g_proc_retains == retains_before);
    u32 child_claims = 0;
    for (u32 i = 0; i < kMemfdMapCap; ++i)
        if (g_memfd_maps[i].in_use && g_memfd_maps[i].owner == &g_proc_b)
            ++child_claims;
    CHECK(child_claims == 0);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, 0x21000) == 3);
    MemfdRelease(idx);
}

// B1: Sequential fork + child exit exceeding kMemfdMapCap (4 in test, 64 in
// kernel) must reap exited child claims instead of exhausting the table.
void TestSequentialForkExitExceedsMapCap()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, kPage, 0, kRw) == 0);
    core::Process children[2]{};
    char as_child0[16]{};
    char as_child1[16]{};
    children[0].as = reinterpret_cast<mm::AddressSpace*>(as_child0);
    children[1].as = reinterpret_cast<mm::AddressSpace*>(as_child1);
    const u32 cycles = kMemfdMapCap * 4u + 5u;
    for (u32 c = 0; c < cycles; ++c)
    {
        core::Process* child = &children[c & 1u];
        // Clear stale fake PTEs for the fresh child slot while keeping parent's
        // PTE intact; previous child remains marked Exited in `g_exited_proc`
        // so MemfdInheritClaimsForFork must reap it before checking capacity.
        for (u32 p = 0; p < kFakePteCap; ++p)
        {
            if (g_fake_ptes[p].in_use && g_fake_ptes[p].as == child->as)
                g_fake_ptes[p] = FakePteEntry{};
        }
        CHECK(MemfdInheritClaimsForFork(&g_proc_a, child));
        CHECK(g_memfd_pool[idx].map_count == 2 && g_memfd_pool[idx].maywrite_maps == 2);
        // Simulate child exiting without explicit munmap.
        g_exited_proc = child;
    }
    // Also exercise MemfdDropProcessClaimsAfterAsDestroy directly on the last child.
    core::Process* last_child = &children[(cycles - 1u) & 1u];
    g_exited_proc = nullptr;
    MemfdDropProcessClaimsAfterAsDestroy(last_child);
    CHECK(g_memfd_pool[idx].map_count == 1 && g_memfd_pool[idx].maywrite_maps == 1);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, kPage) == 1);
    CHECK(g_memfd_pool[idx].map_count == 0 && g_memfd_pool[idx].maywrite_maps == 0);
    CHECK(g_proc_retains == g_proc_releases);
    MemfdRelease(idx);
}

// B2: Atomic MAP_FIXED reserve/commit/abort blocks concurrent F_SEAL_WRITE
// BEFORE PrepareFixedTargetRange and reserves the middle-split slot up front.
void TestMapFixedAtomicReservationAndMiddleSplit()
{
    ResetWorld();
    const u32 dst_idx = NewMemfd(true);
    const u32 src_idx = NewMemfd(true);
    CHECK(MemfdMapShared(&g_proc_a, dst_idx, 0x10000, 3 * kPage, 0, kRw) == 0);

    // Fill 2 of the remaining 3 slots (kMemfdMapCap == 4) on dst_idx, leaving ONLY 1 free slot
    // while keeping src_idx at maywrite_maps == 0.
    CHECK(MemfdMapShared(&g_proc_b, dst_idx, 0x40000, kPage, 0, kRw) == 0);
    CHECK(MemfdMapShared(&g_proc_b, dst_idx, 0x50000, kPage, 0, kRw) == 0);

    // 1. Direct middle-split munmap with 0 free slots fails -ENOMEM, preserving all 3 pages.
    CHECK(MemfdMapShared(&g_proc_b, dst_idx, 0x60000, kPage, 0, kRw) == 0);
    const u32 refs_before = g_memfd_pool[dst_idx].refs;
    CHECK(MemfdUnmapRange(&g_proc_a, 0x11000, kPage) == kENOMEM);
    CHECK(CountFakePtes(g_proc_a.as) == 3 && g_memfd_pool[dst_idx].refs == refs_before);

    // 2. With 1 free slot, MAP_FIXED middle-split reservation MUST fail -ENOMEM
    //    BEFORE PrepareFixedTargetRange touches the destination!
    CHECK(MemfdUnmapRange(&g_proc_b, 0x60000, kPage) == 1);
    MemfdMapReservation res{};
    CHECK(MemfdReserveMapShared(&g_proc_a, src_idx, 0x11000, kPage, 0, kRw, true, &res) == kENOMEM);
    CHECK(!res.active);
    CHECK(CountFakePtes(g_proc_a.as) == 3);

    // 3. With EXACTLY 2 free slots (0x10000 and 0x40000 occupied), MAP_FIXED
    //    middle-split reserves BOTH map_slot and split_slot (leaving 0 free
    //    slots) AND immediately blocks concurrent F_ADD_SEALS(F_SEAL_WRITE)!
    CHECK(MemfdUnmapRange(&g_proc_b, 0x50000, kPage) == 1);
    CHECK(g_memfd_pool[src_idx].maywrite_maps == 0);
    CHECK(MemfdReserveMapShared(&g_proc_a, src_idx, 0x11000, kPage, 0, kRw, true, &res) == 0);
    CHECK(res.active && res.map_slot >= 0 && res.split_slot >= 0);
    // All 4 slots are now occupied: a peer mapping fails -ENOMEM, proving
    // reservation succeeded at the exact 2-free-slot boundary with 0 spares.
    CHECK(MemfdMapShared(&g_proc_b, dst_idx, 0x50000, kPage, 0, kRw) == kENOMEM);
    // Concurrent F_SEAL_WRITE MUST see maywrite_maps == 1 and fail -EBUSY!
    CHECK(MemfdAddSeals(src_idx, kFSealWrite, true) == kMemfdEBUSY);
    // Dedicated split_slot lets middle-split teardown + commit succeed with 0 free slots!
    CHECK(MemfdUnmapRangeWithSplitReserve(&g_proc_a, 0x11000, kPage, &res.split_slot) == 1);
    CHECK(res.split_slot == -1);
    CHECK(MemfdCommitMapShared(&res) == 0);
    CHECK(!res.active);
    CHECK(CountFakePtes(g_proc_a.as) == 3);
    CHECK(FindFakePte(g_proc_a.as, 0x11000)->phys == g_memfd_pool[src_idx].frames[0]);

    // 4. Abort cleanly restores both slots, counts, and refs.
    CHECK(MemfdUnmapRange(&g_proc_b, 0x40000, kPage) == 1);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, 3 * kPage) == 3);
    const u32 ret0 = g_proc_retains;
    const u32 rel0 = g_proc_releases;
    CHECK(MemfdReserveMapShared(&g_proc_a, src_idx, 0x20000, kPage, 0, kRw, false, &res) == 0);
    CHECK(g_memfd_pool[src_idx].map_count == 1 && g_memfd_pool[src_idx].maywrite_maps == 1);
    MemfdAbortMapShared(&res);
    CHECK(!res.active);
    CHECK(g_memfd_pool[src_idx].map_count == 0 && g_memfd_pool[src_idx].maywrite_maps == 0);
    CHECK((g_proc_retains - ret0) == (g_proc_releases - rel0));
    MemfdRelease(dst_idx);
    MemfdRelease(src_idx);
}

// I7 + Codex I9: Mixed-protection multi-run fork failure rolls back cleanly,
// and an unmap failure during rollback pins the un-unmapped claim safely.
void TestForkMixedProtPartialFailureAndPinnedRollback()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    CHECK(MemfdMapShared(&g_proc_a, idx, 0x10000, 3 * kPage, 0, kRw) == 0);
    // Make middle page RO so fork splits into 3 runs: [RW], [RO], [RW].
    CHECK(MemfdProtectPage(&g_proc_a, 0x11000, kRo) == 1);
    const u32 refs0 = g_memfd_pool[idx].refs;
    const u32 ret0 = g_proc_retains;
    const u32 rel0 = g_proc_releases;
    g_fail_map_after = 1; // Run 0 (page 0 RW) succeeds, run 1 (page 1 RO) fails.
    CHECK(!MemfdInheritClaimsForFork(&g_proc_a, &g_proc_b));
    g_fail_map_after = -1;
    CHECK(CountFakePtes(g_proc_b.as) == 0);
    CHECK(!MemfdHasBorrowedUserMappings(&g_proc_b));
    CHECK(g_memfd_pool[idx].refs == refs0);
    CHECK((g_proc_retains - ret0) == (g_proc_releases - rel0));

    // If rollback unmap itself fails on run 0, the partially mapped claim MUST
    // stay pinned with page_count == 1 (never freeing frames below live PTE).
    g_fail_map_after = 1;
    g_fail_next_unmap = true;
    CHECK(!MemfdInheritClaimsForFork(&g_proc_a, &g_proc_b));
    g_fail_map_after = -1;
    g_fail_next_unmap = false;
    CHECK(CountFakePtes(g_proc_b.as) == 1);
    CHECK(MemfdHasBorrowedUserMappings(&g_proc_b));
    CHECK(g_memfd_pool[idx].map_count == 2);
    // Subsequent teardown cleans up the pinned 1-page child claim cleanly.
    CHECK(MemfdTeardownProcessMappings(&g_proc_b));
    CHECK(CountFakePtes(g_proc_b.as) == 0);
    CHECK(g_memfd_pool[idx].map_count == 1);
    CHECK(MemfdUnmapRange(&g_proc_a, 0x10000, 3 * kPage) == 3);
    CHECK(g_proc_retains == g_proc_releases);
    MemfdRelease(idx);
}

// I6 / Codex I8: Behavioral DoFcntl seal dispatch (FcntlHandleSeals).
void TestFcntlSealDispatchBehavioral()
{
    ResetWorld();
    const u32 idx = NewMemfd(true);
    const u32 unsealed_disallowed = NewMemfd(false);

    core::LinuxFdAcquired acq{};
    // 1. Read-only non-memfd: F_ADD_SEALS -> -EPERM (FMODE_WRITE checked first).
    acq.snapshot.state = 2;
    acq.snapshot.ofd = 1;
    g_ofd_status_flags = 0; // O_RDONLY
    CHECK(FcntlHandleSeals(&acq, 1033, kFSealGrow) == kEPERM);
    CHECK(g_io_guard_depth == 0);
    // 2. Writable non-memfd: F_ADD_SEALS -> -EINVAL, F_GET_SEALS -> -EINVAL.
    g_ofd_status_flags = 2; // O_RDWR
    CHECK(FcntlHandleSeals(&acq, 1033, kFSealGrow) == kEINVAL);
    CHECK(FcntlHandleSeals(&acq, 1034, 0) == kEINVAL);
    CHECK(g_io_guard_depth == 0);
    // 3. Read-only memfd: F_ADD_SEALS -> -EPERM, F_GET_SEALS -> 0.
    acq.snapshot.state = 14;
    acq.snapshot.first_cluster = idx;
    g_ofd_status_flags = 0; // O_RDONLY
    CHECK(FcntlHandleSeals(&acq, 1033, kFSealGrow) == kEPERM);
    CHECK(FcntlHandleSeals(&acq, 1034, 0) == 0);
    CHECK(g_io_guard_depth == 0);
    // 4. Writable memfd: invalid seal bit -> -EINVAL; valid seals update state.
    g_ofd_status_flags = 2; // O_RDWR
    CHECK(FcntlHandleSeals(&acq, 1033, 0x80) == kEINVAL);
    CHECK(FcntlHandleSeals(&acq, 1033, kFSealGrow | kFSealShrink) == 0);
    CHECK(FcntlHandleSeals(&acq, 1034, 0) == static_cast<i64>(kFSealGrow | kFSealShrink));
    // 5. Memfd without MFD_ALLOW_SEALING starts sealed with F_SEAL_SEAL.
    acq.snapshot.first_cluster = unsealed_disallowed;
    CHECK(FcntlHandleSeals(&acq, 1034, 0) == static_cast<i64>(kFSealSeal));
    CHECK(FcntlHandleSeals(&acq, 1033, kFSealWrite) == kEPERM);
    CHECK(g_io_guard_depth == 0);

    MemfdRelease(idx);
    MemfdRelease(unsealed_disallowed);
}

} // namespace

int main()
{
    TestNoAllowSealing();
    TestWriteSeal();
    TestGrowShrinkSeals();
    TestMapClaims();
    TestPreSealReadOnlyClaim();
    TestDeadOwnerReaped();
    TestForkInheritsClaims();
    TestForkMidMapFailureIsAtomic();
    TestForkTableFull();
    TestFailedUnmapPreservesClaimAndBlocksSeal();
    TestExecTeardownUnmapsAndReleasesClaims();
    TestRejectedMapDoesNotGrowSizeAndEofMapPreservesSize();
    TestPartialMunmapTrimAndSplit();
    TestMemfdMprotectAndStickyWx();
    TestGrowSealPageBoundaryShortWrite();
    TestSequentialForkExitExceedsMapCap();
    TestMapFixedAtomicReservationAndMiddleSplit();
    TestForkMixedProtPartialFailureAndPinnedRollback();
    TestFcntlSealDispatchBehavioral();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_linux_memfd_seal_state_l10: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_linux_memfd_seal_state_l10: all checks passed\n");
    return 0;
}
