#pragma once
// Rig for host tests of kernel/subsystems/linux/syscall_mm.cpp: the whole
// production TU is included, so its file-local helpers are callable, on top of
// a model address space (one row per present page, owned or borrowed). Every
// page-table question is counted, and a walk that asks too many throws, so an
// unbounded loop fails the test instead of hanging it. What no test reaches is
// in linux_mm_rig_absent.cpp and aborts when called.
//
// Include exactly once, from the test's own .cpp.

#include "util/types.h"

namespace duetos::subsystems::linux::internal
{
// signal_deliver.h leaves this one out of host builds.
bool LinuxIsRangeSealed(u64 pid, u64 addr, u64 len);
} // namespace duetos::subsystems::linux::internal

#include "subsystems/linux/syscall_mm.cpp"

#include "mm/cow.h"

#include <array>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <vector>

namespace linux_mm_rig
{
using namespace duetos;

struct RunawayWalk
{
};

struct Page
{
    u64 pte; // flags only
    std::shared_ptr<std::array<u8, 4096>> data;
    bool borrowed;
    bool reserved; // mapped under a reservation that is not committed yet
};

constexpr u64 kFrameBudget = 65534;
constexpr u64 kNoPage = ~u64{0};

inline core::Process g_proc;
inline mm::AddressSpace* const g_as = reinterpret_cast<mm::AddressSpace*>(0x1000);
inline std::map<u64, Page> g_pages;
inline std::map<u64, std::shared_ptr<std::array<u8, 4096>>> g_frames;
inline u64 g_next_frame = 0x100000;
inline u64 g_steps = 0; // page-table questions and unmap calls
inline u64 g_step_limit = 1'000'000;
inline u64 g_allocated = 0;
inline i64 g_charged_bytes = 0;
// [lo, hi) of file mappings. A page of g_pages inside one is a resident page
// of that mapping: in the ledger and the frame budget like any other, but not
// an anonymous page.
inline std::vector<std::array<u64, 2>> g_file_vmas;

inline bool InFileVma(u64 va)
{
    for (const auto& vma : g_file_vmas)
        if (va >= vma[0] && va < vma[1])
            return true;
    return false;
}
inline u64 g_seal_lo = 0;
inline u64 g_seal_hi = 0;

inline void Step()
{
    if (++g_steps > g_step_limit)
        throw RunawayWalk{};
}

inline std::shared_ptr<std::array<u8, 4096>> NewData(u8 fill)
{
    auto data = std::make_shared<std::array<u8, 4096>>();
    data->fill(fill);
    return data;
}

constexpr u64 kUserRw = mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;

inline void AddPage(u64 va, std::shared_ptr<std::array<u8, 4096>> data, bool borrowed, u64 pte = kUserRw)
{
    g_pages[va] = Page{pte | (borrowed ? mm::kPageUserBorrowed : 0), std::move(data), borrowed, false};
}

inline u64 OwnedPages()
{
    u64 n = 0;
    for (const auto& [va, page] : g_pages)
        n += page.borrowed ? 0 : 1;
    return n;
}

// A question answered by scanning the owned-page ledger, as the kernel does.
inline void StepLedgerScan()
{
    g_steps += OwnedPages();
    Step();
}

inline void Reset()
{
    std::memset(static_cast<void*>(&g_proc), 0, sizeof(g_proc));
    g_proc.pid = 42;
    g_proc.as = g_as;
    g_proc.abi_flavor = core::kAbiLinux;
    g_proc.linux_brk_base = 0x10000000;
    g_proc.linux_brk_current = 0x10000000;
    g_proc.linux_mmap_cursor = 0x700000000000;
    g_pages.clear();
    g_frames.clear();
    g_file_vmas.clear();
    g_steps = 0;
    g_allocated = 0;
    g_charged_bytes = 0;
    g_seal_lo = g_seal_hi = 0;
}
} // namespace linux_mm_rig

namespace duetos::core
{
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
bool ProcessHasCap(const Process*, Cap)
{
    return false;
}
Process* CurrentProcess()
{
    return &linux_mm_rig::g_proc;
}
ScopedProcessRuntimeAccess::ScopedProcessRuntimeAccess(Process* p) : m_process(p) {}
ScopedProcessRuntimeAccess::~ScopedProcessRuntimeAccess() {}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::fs
{
i64 IoUringUnmapRange(core::Process*, u64, u64)
{
    return 0;
}
} // namespace duetos::fs

namespace duetos::mm
{
using namespace linux_mm_rig;

core::Result<PhysAddr> AllocateFrame()
{
    ++g_allocated;
    g_next_frame += 4096;
    g_frames[g_next_frame] = NewData(0);
    return g_next_frame;
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}
void FreeFrame(PhysAddr frame)
{
    g_frames.erase(frame);
}
u64 AddressSpaceProbePteRaw(const AddressSpace*, u64 va)
{
    Step();
    const auto it = g_pages.find(va);
    return it == g_pages.end() ? 0 : it->second.pte;
}
u64 AddressSpaceNextPresentPage(const AddressSpace*, u64 va, u64 hi)
{
    Step();
    const auto it = g_pages.lower_bound(va);
    return it == g_pages.end() || it->first >= hi ? kNoPage : it->first;
}
u64 AddressSpaceFrameBudgetFree(const AddressSpace*)
{
    return kFrameBudget - OwnedPages();
}
u64 AddressSpaceLastFileVmaPage(const AddressSpace*, u64, u64)
{
    return kNoPage;
}
// Unmaps the resident pages of file mappings in [lo, hi) and drops the
// mappings that lie in it (the tests replace whole mappings).
i64 AddressSpaceUnmapFileRange(AddressSpace*, u64 lo, u64 hi)
{
    i64 unmapped = 0;
    for (auto it = g_pages.lower_bound(lo); it != g_pages.end() && it->first < hi;)
    {
        if (!InFileVma(it->first))
        {
            ++it;
            continue;
        }
        it = g_pages.erase(it);
        ++unmapped;
    }
    std::erase_if(g_file_vmas, [lo, hi](const std::array<u64, 2>& vma) { return vma[0] >= lo && vma[1] <= hi; });
    return unmapped;
}
u64 AddressSpaceFileVmaEnd(const AddressSpace*, u64 va)
{
    for (const auto& vma : g_file_vmas)
    {
        Step();
        if (va >= vma[0] && va < vma[1])
            return vma[1];
    }
    return 0;
}
bool AddressSpaceProtectFileRange(AddressSpace*, u64, u64, u64, bool)
{
    return true;
}
// One step, no ledger scan: test_mm_protect_ledger_cost holds the kernel to that.
bool AddressSpaceProtectUserPage(AddressSpace*, u64 va, u64 flags)
{
    Step();
    const auto it = g_pages.find(va);
    if (it == g_pages.end() || it->second.borrowed)
        return false;
    it->second.pte = UserPteMergedFlagsForProtect(it->second.pte, flags) | kPagePresent;
    return true;
}
u64 AddressSpaceDropFileRangePages(AddressSpace*, u64, u64)
{
    return 0;
}
u64 AddressSpaceUnmapOwnedRange(AddressSpace*, u64 lo, u64 hi, u64* jit_pages)
{
    StepLedgerScan();
    u64 unmapped = 0;
    for (auto it = g_pages.lower_bound(lo); it != g_pages.end() && it->first < hi;)
    {
        if (it->second.borrowed)
        {
            ++it;
            continue;
        }
        Step();
        if (jit_pages != nullptr && (it->second.pte & kPageUserJit) != 0)
            ++*jit_pages;
        it = g_pages.erase(it);
        ++unmapped;
    }
    return unmapped;
}
bool AddressSpaceUnmapUserPage(AddressSpace*, u64 va)
{
    StepLedgerScan();
    const auto it = g_pages.find(va);
    if (it == g_pages.end() || it->second.borrowed)
        return false;
    g_pages.erase(it);
    return true;
}
bool AddressSpaceMapUserPage(AddressSpace*, u64 va, PhysAddr frame, u64 flags)
{
    if (g_pages.count(va) != 0 || OwnedPages() >= kFrameBudget)
        return false; // the kernel refuses a present page
    AddPage(va, g_frames.at(frame), false, flags);
    return true;
}
u64 AddressSpaceCountOwnedNonFilePages(const AddressSpace*, u64 lo, u64 hi)
{
    u64 n = 0;
    for (auto it = g_pages.lower_bound(lo); it != g_pages.end() && it->first < hi; ++it)
        n += it->second.borrowed || InFileVma(it->first) ? 0 : 1;
    return n;
}
OwnedPageCounts AddressSpaceCountOwnedPages(const AddressSpace*, u64 lo, u64 hi)
{
    OwnedPageCounts counts{};
    for (auto it = g_pages.lower_bound(lo); it != g_pages.end() && it->first < hi; ++it)
    {
        if (!it->second.borrowed)
            ++(InFileVma(it->first) ? counts.file : counts.non_file);
    }
    return counts;
}
bool AddressSpaceTrySnapshotUserRegionSummary(const AddressSpace*, AddressSpaceUserRegionSummary* out)
{
    *out = {};
    for (const auto& [va, page] : g_pages)
    {
        if (page.borrowed)
            continue;
        if (out->page_count++ == 0)
            out->min_vaddr = va;
        out->max_vaddr_exclusive = va + 4096;
    }
    return true;
}
bool AddressSpaceReserveUserRange(AddressSpace* as, u64 lo, u64 hi, AddressSpaceReservationToken* out)
{
    const auto it = g_pages.lower_bound(lo);
    if (it != g_pages.end() && it->first < hi)
        return false;
    *out = AddressSpaceReservationToken(as, 1);
    return true;
}
bool AddressSpaceMapReservedUserPage(AddressSpace* as, const AddressSpaceReservationToken&, u64 va, PhysAddr frame,
                                     u64 flags)
{
    if (!AddressSpaceMapUserPage(as, va, frame, flags))
        return false;
    g_pages.at(va).reserved = true;
    return true;
}
bool AddressSpaceCommitUserReservation(AddressSpace*, const AddressSpaceReservationToken&, u64 lo, u64 hi)
{
    for (auto it = g_pages.lower_bound(lo); it != g_pages.end() && it->first < hi; ++it)
        it->second.reserved = false;
    return true;
}
bool AddressSpaceReleaseUserReservation(AddressSpace*, const AddressSpaceReservationToken&, u64 lo, u64 hi)
{
    for (auto it = g_pages.lower_bound(lo); it != g_pages.end() && it->first < hi;)
        it = it->second.reserved ? g_pages.erase(it) : std::next(it);
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    const u64 va = reinterpret_cast<u64>(dst);
    for (u64 done = 0; done < len;)
    {
        const u64 at = (va + done) & 4095;
        const u64 part = len - done < 4096 - at ? len - done : 4096 - at;
        const auto it = g_pages.find(va + done - at);
        if (it == g_pages.end())
            return false;
        std::memcpy(it->second.data->data() + at, static_cast<const u8*>(src) + done, part);
        done += part;
    }
    return true;
}
} // namespace duetos::mm

namespace duetos::subsystems::linux
{
void LinuxCgroupUnchargePidMemoryClamped(u32, u64 bytes)
{
    linux_mm_rig::g_charged_bytes -= static_cast<i64>(bytes);
}
i64 LinuxCgroupChargePidMemoryChecked(u32, u64 bytes, bool*)
{
    linux_mm_rig::g_charged_bytes += static_cast<i64>(bytes);
    return 0;
}
void LinuxCgroupReconcilePidMemory(u32, u64 precharged, u64 removed_pages, u64 added_pages, u64 page_size)
{
    linux_mm_rig::g_charged_bytes += static_cast<i64>(added_pages * page_size) -
                                     static_cast<i64>(removed_pages * page_size) - static_cast<i64>(precharged);
}
} // namespace duetos::subsystems::linux

namespace duetos::subsystems::linux::internal
{
bool LinuxIsRangeSealed(u64, u64 addr, u64 len)
{
    return addr < linux_mm_rig::g_seal_hi && linux_mm_rig::g_seal_lo < addr + len;
}
i64 MemfdUnmapRange(core::Process*, u64, u64)
{
    return 0;
}
i64 MemfdUnmapRangeWithSplitReserve(core::Process*, u64, u64, i32*)
{
    return 0;
}
bool MemfdRangeOverlaps(core::Process*, u64, u64)
{
    return false;
}
bool MemfdRangeDeniesWrite(core::Process*, u64, u64)
{
    return false;
}
i64 MemfdProtectPage(core::Process*, u64, u64)
{
    return 0;
}
} // namespace duetos::subsystems::linux::internal

namespace linux_mm_rig
{
namespace li = ::duetos::subsystems::linux::internal;

constexpr u64 kProtRw = 3;
constexpr u64 kPrivateAnon = 0x22;
constexpr u64 kSharedAnon = 0x21;

inline i64 MmapAnon(u64 len, u64 flags)
{
    return li::DoMmap(0, len, kProtRw, flags, ~u64{0}, 0);
}

// Runs `body`; a runaway walk counts as a failure of the test.
template <typename Body> void Bounded(const char* what, Body body)
{
    g_steps = 0;
    try
    {
        body();
    }
    catch (const RunawayWalk&)
    {
        std::printf("%s: gave up after %llu page-table steps\n", what, static_cast<unsigned long long>(g_step_limit));
        EXPECT_TRUE(false);
    }
}
} // namespace linux_mm_rig
