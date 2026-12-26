// Host test for kernel/subsystems/win32/vmap_syscall.cpp
// Win32VmapProtectTracked, reached from SYS_VM_PROTECT with a foreign
// target. The tracker core, its JIT-policy helpers, the Win32 protection
// constants and the region lookup are extracted verbatim from the shipping TU
// by the fu-vm block in tests/host/CMakeLists.txt; only the per-page
// AddressSpace / JIT-flip primitives are recorded instead of executed.
//
// w3a-h10: the exec/JIT decision used only the TARGET's jit=1 + kCapJitCode,
// so a kCapDebug holder without kCapJitCode could flip a target's JIT region
// between RW and RX. A foreign caller must now hold kCapJitCode itself.

#include "host_test_helper.h"

#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/win32/vmap_syscall.h"
#include "subsystems/win32/win32_page_prot.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <set>

namespace
{

using duetos::u32;
using duetos::u64;

struct HostModel
{
    std::map<const duetos::core::Process*, std::set<u32>> caps;
    std::map<u64, u64> ptes; // page va -> pte, one shared AS model (pages are disjoint per test)
    std::set<u64> fail_protect_vas;
    std::set<u64> fail_mark_jit_vas;
    std::set<u64> fail_flip_jit_vas;
    std::set<u64> fail_unmap_vas;
    u64 fail_alloc_after = ~0ULL;
    u64 alloc_calls = 0;
    u64 next_frame = 0x100000ULL;
    u64 jit_flips = 0;
    u64 plain_protects = 0;
};

HostModel g_m;

} // namespace

namespace duetos::core
{
bool ProcessHasCap(const Process* process, Cap cap)
{
    const auto it = g_m.caps.find(process);
    return it != g_m.caps.end() && it->second.contains(static_cast<u32>(cap));
}
} // namespace duetos::core

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    if (g_m.alloc_calls >= g_m.fail_alloc_after)
        return core::Err{core::ErrorCode::OutOfMemory};
    ++g_m.alloc_calls;
    const PhysAddr f = g_m.next_frame;
    g_m.next_frame += kPageSize;
    return f;
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}

void FreeFrame(PhysAddr) {}

u64 AddressSpaceProbePteRaw(const AddressSpace*, u64 virt)
{
    const auto it = g_m.ptes.find(virt);
    return it == g_m.ptes.end() ? 0 : it->second;
}

bool AddressSpaceMapUserPage(AddressSpace*, u64 virt, PhysAddr frame, u64 flags)
{
    if (g_m.ptes.contains(virt))
        return false;
    g_m.ptes[virt] = (frame & ~0xFFFULL) | UserPteStickyFlagsForMap(flags) | kPagePresent;
    return true;
}

bool AddressSpaceUnmapUserPage(AddressSpace*, u64 virt)
{
    if (g_m.fail_unmap_vas.contains(virt))
        return false;
    return g_m.ptes.erase(virt) != 0;
}

bool AddressSpaceProtectUserPage(AddressSpace*, u64 virt, u64 new_flags)
{
    ++g_m.plain_protects;
    auto it = g_m.ptes.find(virt);
    if (it == g_m.ptes.end() || g_m.fail_protect_vas.contains(virt))
        return false;
    const u64 frame = it->second & 0x000FFFFFFFFFF000ULL;
    it->second = frame | UserPteMergedFlagsForProtect(it->second, new_flags) | kPagePresent;
    return true;
}

// L09 C5: PAGE_NOACCESS / armed PAGE_GUARD leaves go through the no-access
// narrowing; mirrors ProtectOwnedUserLeaf (clears kPageUser, kPageWritable,
// kPageUserJit; preserves frame + sticky kPageUserEverWritable + NX).
bool AddressSpaceProtectUserPageNoAccess(AddressSpace*, u64 virt)
{
    ++g_m.plain_protects;
    auto it = g_m.ptes.find(virt);
    if (it == g_m.ptes.end() || g_m.fail_protect_vas.contains(virt))
        return false;
    const u64 frame = it->second & 0x000FFFFFFFFFF000ULL;
    const u64 merged = UserPteMergedFlagsForProtect(it->second, kPagePresent | kPageUser | kPageNoExecute);
    it->second = UserPteFlagsForNoAccess(frame | merged | kPagePresent);
    return true;
}

bool AddressSpaceMarkJitPage(AddressSpace*, u64 virt)
{
    auto it = g_m.ptes.find(virt);
    if (it == g_m.ptes.end() || g_m.fail_mark_jit_vas.contains(virt))
        return false;
    it->second |= kPageUserJit;
    return true;
}

bool AddressSpaceFlipJitPage(AddressSpace*, u64 virt, bool to_exec)
{
    auto it = g_m.ptes.find(virt);
    if (it == g_m.ptes.end() || !UserPteIsJit(it->second) || g_m.fail_flip_jit_vas.contains(virt))
        return false;
    ++g_m.jit_flips;
    it->second = UserPteFlagsForJitFlip(it->second, to_exec);
    return true;
}

bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    std::memcpy(user_dst, kernel_src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::subsystems::win32
{
namespace
{
// The real scope toggles IF for TLB shootdowns; a user-provided ctor/dtor
// keeps the unused-variable diagnostic quiet exactly as the real class does.
class ScopedIrqEnableForVmapShootdown
{
  public:
    ScopedIrqEnableForVmapShootdown() {}
    ~ScopedIrqEnableForVmapShootdown() {}
};

#include "fuvm_vmap_constants.inc"
#include "fuvm_try_ceil_pages_for_vmap.inc"
#include "fuvm_win32_prot_to_page_flags.inc"
#include "fuvm_apply_win32_leaf_flags.inc"
#include "fuvm_map_win32_commit_page.inc"
#include "fuvm_process_allows_jit_wx.inc"
#include "fuvm_is_win32_exec_prot.inc"
#include "fuvm_win32_jit_prot_to_initial_state.inc"
#include "fuvm_try_reserve_jit_pages.inc"
#include "fuvm_release_jit_pages.inc"
#include "fuvm_find_region_containing.inc"
#include "fuvm_commit_pages.inc"
#include "fuvm_commit_large_range.inc"
#include "fuvm_decommit_large_range.inc"
#include "fuvm_protect_jit_region_page.inc"
} // namespace

#include "fuvm_win32_vmap_protect_tracked.inc"
} // namespace duetos::subsystems::win32

namespace
{

using namespace duetos;
using namespace duetos::core;
using subsystems::win32::Win32VmapProtectTracked;
using subsystems::win32::Win32VmapTrackedResult;

constexpr u64 kJitBase = 0x60000000ULL;
constexpr u64 kDataBase = 0x61000000ULL;
constexpr u64 kPage = mm::kPageSize;

struct TestProc
{
    mm::AddressSpace as{};
    std::unique_ptr<Process> proc;
};

std::unique_ptr<TestProc> MakeProc()
{
    auto tp = std::make_unique<TestProc>();
    tp->proc = std::make_unique<Process>();
    std::memset(static_cast<void*>(tp->proc.get()), 0, sizeof(Process));
    tp->proc->as = &tp->as;
    return tp;
}

void AddRegion(Process& p, u64 slot, u64 base, bool is_jit)
{
    auto& r = p.vmap_regions[slot];
    r.in_use = true;
    r.is_jit = is_jit;
    r.base_va = base;
    r.pages = 4;
    r.committed_bits = 0xF;
    r.protection = 0x04;
    for (u64 i = 0; i < 4; ++i)
    {
        g_m.ptes[base + i * kPage] =
            mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute | (is_jit ? mm::kPageUserJit : 0);
    }
}

// The JIT-enabled target, a debugger without kCapJitCode, a debugger with it.
void TestForeignJitProtectNeedsCallerJitCap()
{
    g_m = HostModel{};
    auto target = MakeProc();
    auto debugger = MakeProc();
    auto jit_debugger = MakeProc();
    target->proc->jit_wx_enabled = true;
    g_m.caps[target->proc.get()] = {kCapJitCode};
    g_m.caps[debugger->proc.get()] = {kCapDebug};
    g_m.caps[jit_debugger->proc.get()] = {kCapDebug, kCapJitCode};
    AddRegion(*target->proc, 0, kJitBase, true);
    AddRegion(*target->proc, 1, kDataBase, false);

    // kCapDebug alone may neither mint RX nor flip back to RW in the JIT region.
    EXPECT_EQ(Win32VmapProtectTracked(debugger->proc.get(), target->proc.get(), kJitBase, kPage, 0x20, 0),
              Win32VmapTrackedResult::Failed);
    EXPECT_EQ(Win32VmapProtectTracked(debugger->proc.get(), target->proc.get(), kJitBase, kPage, 0x04, 0),
              Win32VmapTrackedResult::Failed);
    EXPECT_EQ(g_m.jit_flips, 0u);
    EXPECT_EQ(g_m.plain_protects, 0u);
    EXPECT_EQ(target->proc->vmap_regions[0].protection, 0x04u);

    // A debugger holding kCapJitCode, and the target itself, may.
    EXPECT_EQ(Win32VmapProtectTracked(jit_debugger->proc.get(), target->proc.get(), kJitBase, kPage, 0x20, 0),
              Win32VmapTrackedResult::Ok);
    EXPECT_EQ(g_m.jit_flips, 1u);
    EXPECT_EQ(Win32VmapProtectTracked(target->proc.get(), target->proc.get(), kJitBase, kPage, 0x04, 0),
              Win32VmapTrackedResult::Ok);
    EXPECT_EQ(g_m.jit_flips, 2u);

    // Non-JIT regions keep the kCapDebug-only reach for data protections and
    // stay non-executable for everyone.
    EXPECT_EQ(Win32VmapProtectTracked(debugger->proc.get(), target->proc.get(), kDataBase, kPage, 0x02, 0),
              Win32VmapTrackedResult::Ok);
    EXPECT_EQ(g_m.plain_protects, 1u);
    EXPECT_EQ(Win32VmapProtectTracked(jit_debugger->proc.get(), target->proc.get(), kDataBase, kPage, 0x20, 0),
              Win32VmapTrackedResult::Failed);

    // Outside every region the tracker declines; a null caller is refused.
    EXPECT_EQ(Win32VmapProtectTracked(debugger->proc.get(), target->proc.get(), 0x62000000ULL, kPage, 0x02, 0),
              Win32VmapTrackedResult::NotTracked);
    EXPECT_EQ(Win32VmapProtectTracked(nullptr, target->proc.get(), kJitBase, kPage, 0x02, 0),
              Win32VmapTrackedResult::Failed);
}

// The target's own JIT authority still gates the JIT path: a JIT-capable
// debugger cannot make RX in a target that never opted in.
void TestForeignJitProtectStillNeedsTargetJit()
{
    g_m = HostModel{};
    auto target = MakeProc();
    auto jit_debugger = MakeProc();
    g_m.caps[jit_debugger->proc.get()] = {kCapDebug, kCapJitCode};
    AddRegion(*target->proc, 0, kJitBase, true);
    EXPECT_EQ(Win32VmapProtectTracked(jit_debugger->proc.get(), target->proc.get(), kJitBase, kPage, 0x20, 0),
              Win32VmapTrackedResult::Failed);
    EXPECT_EQ(g_m.jit_flips, 0u);
}

// L09 C5 r2: re-committing already-committed pages in a small (<= 32-page)
// region must update their hardware PTE flags via ApplyWin32LeafFlags —
// including narrowing to PAGE_NOACCESS / PAGE_GUARD and restoring RO/RW.
void TestCommitPagesRecommitNoAccessAndGuard()
{
    using namespace subsystems::win32;
    g_m = HostModel{};
    auto proc = MakeProc();
    auto& r = proc->proc->vmap_regions[0];
    r.in_use = true;
    r.is_jit = false;
    r.base_va = kDataBase;
    r.pages = 4;
    r.protection = 0x04;

    u64 rw_flags = 0;
    u64 ro_flags = 0;
    u64 noaccess_flags = 0;
    u64 guard_flags = 0;
    bool guard = false;
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageReadWrite, rw_flags, guard));
    EXPECT_FALSE(guard);
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageReadOnly, ro_flags, guard));
    EXPECT_FALSE(guard);
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageNoAccess, noaccess_flags, guard));
    EXPECT_FALSE(guard);
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageReadWrite | kWin32PageGuard, guard_flags, guard));
    EXPECT_TRUE(guard);

    // Initial commit of pages 0..1 as PAGE_READWRITE.
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x3u, rw_flags, false, false));
    EXPECT_EQ(r.committed_bits, 0x3u);
    EXPECT_TRUE((g_m.ptes[kDataBase] & (mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute)) ==
                (mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute));

    // Re-commit already-committed page 0 as PAGE_NOACCESS: PTE must drop User and Writable.
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x1u, noaccess_flags, false, false));
    const u64 na_pte = g_m.ptes[kDataBase];
    EXPECT_TRUE((na_pte & mm::kPagePresent) != 0);
    EXPECT_TRUE((na_pte & mm::kPageNoExecute) != 0);
    EXPECT_EQ(na_pte & mm::kPageUser, 0ULL);
    EXPECT_EQ(na_pte & mm::kPageWritable, 0ULL);
    // Page 1 was not in commit_mask and stays RW.
    EXPECT_TRUE((g_m.ptes[kDataBase + kPage] & (mm::kPageUser | mm::kPageWritable)) ==
                (mm::kPageUser | mm::kPageWritable));

    // Re-commit page 0 back to PAGE_READONLY: User restored, Writable clear.
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x1u, ro_flags, false, false));
    const u64 ro_pte = g_m.ptes[kDataBase];
    EXPECT_TRUE((ro_pte & (mm::kPagePresent | mm::kPageUser | mm::kPageNoExecute)) ==
                (mm::kPagePresent | mm::kPageUser | mm::kPageNoExecute));
    EXPECT_EQ(ro_pte & mm::kPageWritable, 0ULL);

    // Mixed re-commit (committed pages 0..1 + uncommitted page 2) with PAGE_READWRITE | PAGE_GUARD.
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x7u, guard_flags, false, false));
    EXPECT_EQ(r.committed_bits, 0x7u);
    for (u64 i = 0; i < 3; ++i)
    {
        const u64 pte = g_m.ptes[kDataBase + i * kPage];
        EXPECT_TRUE((pte & mm::kPagePresent) != 0);
        EXPECT_TRUE((pte & mm::kPageNoExecute) != 0);
        EXPECT_EQ(pte & mm::kPageUser, 0ULL);
        EXPECT_EQ(pte & mm::kPageWritable, 0ULL);
    }
}

// L09 C5 r2: re-committing a JIT page with a non-JIT protection (PAGE_NOACCESS
// or PAGE_READONLY) clears kPageUserJit, restores NX, and releases JIT quota.
void TestCommitPagesRecommitDowngradesJitAndReleasesQuota()
{
    using namespace subsystems::win32;
    g_m = HostModel{};
    auto proc = MakeProc();
    proc->proc->jit_wx_enabled = true;
    g_m.caps[proc->proc.get()] = {kCapJitCode};
    auto& r = proc->proc->vmap_regions[0];
    r.in_use = true;
    r.is_jit = true;
    r.base_va = kJitBase;
    r.pages = 4;
    r.protection = static_cast<u32>(kWin32PageExecuteRead);

    u64 jit_flags = 0;
    u64 noaccess_flags = 0;
    u64 ro_flags = 0;
    bool initial_exec = false;
    bool guard = false;
    EXPECT_TRUE(Win32JitProtToInitialState(kWin32PageExecuteRead, jit_flags, initial_exec, guard));
    EXPECT_TRUE(initial_exec);
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageNoAccess, noaccess_flags, guard));
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageReadOnly, ro_flags, guard));

    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x3u, jit_flags, true, true));
    EXPECT_EQ(proc->proc->jit_pages_used, 2u);
    EXPECT_TRUE(mm::UserPteIsJit(g_m.ptes[kJitBase]));
    EXPECT_EQ(g_m.ptes[kJitBase] & mm::kPageNoExecute, 0ULL);
    EXPECT_TRUE(mm::UserPteIsJit(g_m.ptes[kJitBase + kPage]));
    EXPECT_EQ(g_m.ptes[kJitBase + kPage] & mm::kPageNoExecute, 0ULL);

    // Re-commit page 0 as PAGE_NOACCESS (non-JIT): drops kPageUserJit, sets NX, releases 1 JIT page.
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x1u, noaccess_flags, false, false));
    EXPECT_EQ(proc->proc->jit_pages_used, 1u);
    EXPECT_EQ(g_m.ptes[kJitBase] & mm::kPageUserJit, 0ULL);
    EXPECT_EQ(g_m.ptes[kJitBase] & mm::kPageUser, 0ULL);
    EXPECT_TRUE((g_m.ptes[kJitBase] & mm::kPageNoExecute) != 0);

    // Re-commit page 1 as PAGE_READONLY (non-JIT): drops kPageUserJit, sets NX, releases last JIT page.
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x2u, ro_flags, false, false));
    EXPECT_EQ(proc->proc->jit_pages_used, 0u);
    EXPECT_EQ(g_m.ptes[kJitBase + kPage] & mm::kPageUserJit, 0ULL);
    EXPECT_TRUE((g_m.ptes[kJitBase + kPage] & (mm::kPageUser | mm::kPageNoExecute)) ==
                (mm::kPageUser | mm::kPageNoExecute));
}

// L09 C5 r2 (#56 I3): refused ApplyWin32LeafFlags (e.g. write-leased or
// borrowed leaf) fails CommitPages (unwinding newly mapped pages) and fails
// Win32VmapProtectTracked without updating r.protection or r.guard_bits.
void TestProtectAndCommitPropagateLeafRefusal()
{
    using namespace subsystems::win32;
    g_m = HostModel{};
    auto proc = MakeProc();
    auto& r = proc->proc->vmap_regions[0];
    r.in_use = true;
    r.is_jit = false;
    r.base_va = kDataBase;
    r.pages = 4;
    r.protection = static_cast<u32>(kWin32PageReadWrite);

    u64 rw_flags = 0;
    u64 noaccess_flags = 0;
    bool guard = false;
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageReadWrite, rw_flags, guard));
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageNoAccess, noaccess_flags, guard));

    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x3u, rw_flags, false, false));
    EXPECT_EQ(r.committed_bits, 0x3u);

    // Pin page 1 so leaf re-protection refuses it.
    g_m.fail_protect_vas.insert(kDataBase + kPage);

    // CommitPages over already-committed page 1 + new page 2 must fail and unwind page 2.
    EXPECT_FALSE(CommitPages(proc->proc.get(), r, 0x6u, noaccess_flags, false, false));
    EXPECT_EQ(r.committed_bits, 0x3u);
    EXPECT_FALSE(g_m.ptes.contains(kDataBase + 2u * kPage));

    // Win32VmapProtectTracked over page 1 must fail without mutating r.protection or r.guard_bits.
    EXPECT_EQ(Win32VmapProtectTracked(proc->proc.get(), proc->proc.get(), kDataBase + kPage, kPage,
                                      kWin32PageReadWrite | kWin32PageGuard, 0),
              Win32VmapTrackedResult::Failed);
    EXPECT_EQ(r.protection, static_cast<u32>(kWin32PageReadWrite));
    EXPECT_EQ(r.guard_bits, 0u);
}

// L09 r3 (B1): re-committing an existing R-X JIT page as RW (PAGE_READWRITE /
// PAGE_EXECUTE_READWRITE, initial_exec=false) must reverse-flip it to RW+NX,
// and refused existing-page JIT promotion must unwind newly mapped pages and
// release unused reserved JIT quota.
void TestCommitPagesJitReverseFlipAndRefusal()
{
    using namespace subsystems::win32;
    g_m = HostModel{};
    auto proc = MakeProc();
    proc->proc->jit_wx_enabled = true;
    g_m.caps[proc->proc.get()] = {kCapJitCode};
    auto& r = proc->proc->vmap_regions[0];
    r.in_use = true;
    r.is_jit = true;
    r.base_va = kJitBase;
    r.pages = 4;
    r.protection = static_cast<u32>(kWin32PageExecuteRead);

    u64 jit_flags = 0;
    u64 rw_flags = 0;
    u64 ro_flags = 0;
    bool initial_exec = false;
    bool guard = false;
    EXPECT_TRUE(Win32JitProtToInitialState(kWin32PageExecuteRead, jit_flags, initial_exec, guard));
    EXPECT_TRUE(initial_exec);
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageReadWrite, rw_flags, guard));
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageReadOnly, ro_flags, guard));

    // Commit page 0 as JIT R-X.
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x1u, jit_flags, true, true, false));
    EXPECT_EQ(proc->proc->jit_pages_used, 1u);
    EXPECT_TRUE(mm::UserPteIsJit(g_m.ptes[kJitBase]));
    EXPECT_EQ(g_m.ptes[kJitBase] & mm::kPageWritable, 0ULL);
    EXPECT_EQ(g_m.ptes[kJitBase] & mm::kPageNoExecute, 0ULL);

    // Re-commit R-X JIT page 0 as PAGE_READWRITE (mark_jit=true, initial_exec=false):
    // must flip back to RW+NX!
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x1u, rw_flags, true, false, false));
    EXPECT_EQ(proc->proc->jit_pages_used, 1u);
    EXPECT_TRUE(mm::UserPteIsJit(g_m.ptes[kJitBase]));
    EXPECT_TRUE((g_m.ptes[kJitBase] & mm::kPageWritable) != 0);
    EXPECT_TRUE((g_m.ptes[kJitBase] & mm::kPageNoExecute) != 0);

    // Commit page 1 as plain RO (non-JIT), then attempt JIT promotion across
    // existing RO page 1 (refused) + brand-new page 2: must fail, unwind page 2,
    // and release all reserved JIT quota for pages 1 & 2.
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x2u, ro_flags, false, false, false));
    EXPECT_EQ(proc->proc->jit_pages_used, 1u);
    g_m.fail_mark_jit_vas.insert(kJitBase + kPage);
    EXPECT_FALSE(CommitPages(proc->proc.get(), r, 0x6u, jit_flags, true, true, false));
    EXPECT_EQ(proc->proc->jit_pages_used, 1u);
    EXPECT_EQ(r.committed_bits, 0x3u);
    EXPECT_FALSE(g_m.ptes.contains(kJitBase + 2u * kPage));

    // Also test ProtectOwnedUserLeaf refusal during existing-page JIT promotion.
    g_m.fail_mark_jit_vas.clear();
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x2u, ro_flags, false, false, false));
    g_m.fail_protect_vas.insert(kJitBase + kPage);
    EXPECT_FALSE(CommitPages(proc->proc.get(), r, 0x6u, jit_flags, true, true, false));
    EXPECT_EQ(proc->proc->jit_pages_used, 1u);
    EXPECT_FALSE(g_m.ptes.contains(kJitBase + 2u * kPage));
}

// L09 r3 (B3): multi-page CommitPages with PAGE_GUARD failing on page 1 must
// never leave page 0 narrowed (!kPageUser) with r.guard_bits bit 0 == 0.
void TestCommitPagesPartialGuardRefusalKeepsGuardBitsConsistent()
{
    using namespace subsystems::win32;
    g_m = HostModel{};
    auto proc = MakeProc();
    proc->proc->jit_wx_enabled = true;
    g_m.caps[proc->proc.get()] = {kCapJitCode};
    auto& r = proc->proc->vmap_regions[0];
    r.in_use = true;
    r.is_jit = true;
    r.base_va = kDataBase;
    r.pages = 4;
    r.protection = static_cast<u32>(kWin32PageReadWrite);

    u64 rw_flags = 0;
    u64 guard_flags = 0;
    bool guard = false;
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageReadWrite, rw_flags, guard));
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageReadWrite | kWin32PageGuard, guard_flags, guard));
    EXPECT_TRUE(guard);

    // Subcase A: 2 plain RW pages; page 1 refuses protect -> page 0 is restored
    // to RW+User and guard_bits stays 0 (atomic rollback).
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x3u, rw_flags, false, false, false));
    g_m.fail_protect_vas.insert(kDataBase + kPage);
    EXPECT_FALSE(CommitPages(proc->proc.get(), r, 0x3u, guard_flags, false, false, true));
    EXPECT_TRUE((g_m.ptes[kDataBase] & (mm::kPageUser | mm::kPageWritable)) == (mm::kPageUser | mm::kPageWritable));
    EXPECT_EQ(r.guard_bits, 0u);

    // Subcase B: page 0 is JIT (cannot restore kPageUserJit via ApplyWin32LeafFlags);
    // page 1 refuses protect -> page 0 stays narrowed (!kPageUser, JIT quota
    // released) AND r.guard_bits bit 0 is set so ring-3 access delivers one-shot
    // GUARD_PAGE_VIOLATION instead of fatal ACCESS_VIOLATION.
    g_m.fail_protect_vas.clear();
    EXPECT_TRUE(CommitPages(proc->proc.get(), r, 0x1u, rw_flags, true, false, false));
    EXPECT_EQ(proc->proc->jit_pages_used, 1u);
    g_m.fail_protect_vas.insert(kDataBase + kPage);
    EXPECT_FALSE(CommitPages(proc->proc.get(), r, 0x3u, guard_flags, false, false, true));
    EXPECT_EQ(proc->proc->jit_pages_used, 0u);
    EXPECT_EQ(g_m.ptes[kDataBase] & mm::kPageUser, 0ULL);
    EXPECT_EQ(r.guard_bits, 0x1u);
}

// L09 r3 (B2 + B1): CommitLargeRange tracks newly mapped pages in a bitmap so
// (a) loop-1 OOM preserves pre-existing committed pages and unwinds only newly
// mapped pages, (b) loop-2 leaf-protect refusal unwinds all newly mapped pages
// (preventing MEM_RELEASE VA recycling over live PTEs), (c) pinned rollback
// widens [committed_lo_page, committed_hi_page), and (d) large JIT R-X -> RW
// reverse flip + refused promotion release quota cleanly.
void TestCommitLargeRangeRollbackAndJit()
{
    using namespace subsystems::win32;
    g_m = HostModel{};
    auto proc = MakeProc();
    proc->proc->jit_wx_enabled = true;
    g_m.caps[proc->proc.get()] = {kCapJitCode};
    constexpr u64 kLargeBase = 0x64000000ULL;
    auto& r = proc->proc->vmap_regions[0];
    r.in_use = true;
    r.is_jit = true;
    r.base_va = kLargeBase;
    r.pages = 64;
    r.protection = static_cast<u32>(kWin32PageReadWrite);

    u64 rw_flags = 0;
    u64 noaccess_flags = 0;
    u64 jit_flags = 0;
    bool initial_exec = false;
    bool guard = false;
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageReadWrite, rw_flags, guard));
    EXPECT_TRUE(Win32ProtToPageFlags(kWin32PageNoAccess, noaccess_flags, guard));
    EXPECT_TRUE(Win32JitProtToInitialState(kWin32PageExecuteRead, jit_flags, initial_exec, guard));

    // Pre-commit only page 10 as RW.
    EXPECT_TRUE(CommitLargeRange(proc->proc.get(), r, 10, 11, rw_flags, false, false));
    EXPECT_EQ(r.committed_lo_page, 10u);
    EXPECT_EQ(r.committed_hi_page, 11u);
    const u64 orig_p10 = g_m.ptes[kLargeBase + 10u * kPage];
    EXPECT_TRUE(orig_p10 != 0);

    // (a) OOM on page 11 after mapping 0..9 and skipping pre-existing page 10:
    // pages 0..9 must unwind while pre-existing page 10 stays untouched!
    g_m.alloc_calls = 0;
    g_m.fail_alloc_after = 10u; // succeeds for 0..9, OOM on 11
    EXPECT_FALSE(CommitLargeRange(proc->proc.get(), r, 0, 12, rw_flags, false, false));
    g_m.fail_alloc_after = ~0ULL;
    EXPECT_EQ(g_m.ptes.size(), 1u);
    EXPECT_EQ(g_m.ptes[kLargeBase + 10u * kPage], orig_p10);
    EXPECT_EQ(r.committed_lo_page, 10u);
    EXPECT_EQ(r.committed_hi_page, 11u);

    // (b) Loop-2 leaf-protect refusal on page 10 after mapping 0..9 and 11:
    // ALL newly mapped pages 0..9 and 11 must unwind so DecommitLargeRange(0,64)
    // leaves zero live PTEs in the entire region.
    g_m.fail_protect_vas.insert(kLargeBase + 10u * kPage);
    EXPECT_FALSE(CommitLargeRange(proc->proc.get(), r, 0, 12, noaccess_flags, false, false));
    g_m.fail_protect_vas.clear();
    EXPECT_EQ(g_m.ptes.size(), 1u);
    EXPECT_EQ(g_m.ptes[kLargeBase + 10u * kPage], orig_p10);
    EXPECT_TRUE(DecommitLargeRange(proc->proc.get(), r, 0, r.pages));
    EXPECT_EQ(g_m.ptes.size(), 0u);
    EXPECT_EQ(r.committed_hi_page, 0u);

    // (c) If rollback unmap fails on newly mapped page 2, committed_lo_page
    // widens to cover page 2 so DecommitLargeRange later reaps it.
    EXPECT_TRUE(CommitLargeRange(proc->proc.get(), r, 10, 11, rw_flags, false, false));
    g_m.fail_unmap_vas.insert(kLargeBase + 2u * kPage);
    g_m.fail_protect_vas.insert(kLargeBase + 10u * kPage);
    EXPECT_FALSE(CommitLargeRange(proc->proc.get(), r, 0, 12, noaccess_flags, false, false));
    g_m.fail_protect_vas.clear();
    EXPECT_EQ(r.committed_lo_page, 2u);
    EXPECT_TRUE(r.committed_hi_page >= 11u);
    g_m.fail_unmap_vas.clear();
    EXPECT_TRUE(DecommitLargeRange(proc->proc.get(), r, 0, r.pages));
    EXPECT_EQ(g_m.ptes.size(), 0u);
    EXPECT_EQ(r.committed_hi_page, 0u);

    // (d) Large JIT R-X -> RW reverse flip and refused JIT promotion quota release.
    EXPECT_TRUE(CommitLargeRange(proc->proc.get(), r, 4, 6, jit_flags, true, true));
    EXPECT_EQ(proc->proc->jit_pages_used, 2u);
    EXPECT_EQ(g_m.ptes[kLargeBase + 4u * kPage] & mm::kPageNoExecute, 0ULL);
    EXPECT_TRUE(CommitLargeRange(proc->proc.get(), r, 4, 6, rw_flags, true, false));
    EXPECT_EQ(proc->proc->jit_pages_used, 2u);
    EXPECT_TRUE((g_m.ptes[kLargeBase + 4u * kPage] & mm::kPageWritable) != 0);
    EXPECT_TRUE((g_m.ptes[kLargeBase + 4u * kPage] & mm::kPageNoExecute) != 0);

    // Existing non-JIT page 8 refuses mark_jit while new page 7 was mapped+marked:
    // page 7 unwinds and jit_pages_used stays 2.
    EXPECT_TRUE(CommitLargeRange(proc->proc.get(), r, 8, 9, rw_flags, false, false));
    g_m.fail_mark_jit_vas.insert(kLargeBase + 8u * kPage);
    EXPECT_FALSE(CommitLargeRange(proc->proc.get(), r, 7, 9, jit_flags, true, true));
    g_m.fail_mark_jit_vas.clear();
    EXPECT_EQ(proc->proc->jit_pages_used, 2u);
    EXPECT_FALSE(g_m.ptes.contains(kLargeBase + 7u * kPage));
    EXPECT_TRUE(g_m.ptes.contains(kLargeBase + 8u * kPage));
}

} // namespace

int main()
{
    TestForeignJitProtectNeedsCallerJitCap();
    TestForeignJitProtectStillNeedsTargetJit();
    TestCommitPagesRecommitNoAccessAndGuard();
    TestCommitPagesRecommitDowngradesJitAndReleasesQuota();
    TestProtectAndCommitPropagateLeafRefusal();
    TestCommitPagesJitReverseFlipAndRefusal();
    TestCommitPagesPartialGuardRefusalKeepsGuardBitsConsistent();
    TestCommitLargeRangeRollbackAndJit();
    return ::duetos_host_test::finish_main("fuvm_vmap_foreign_jit");
}
