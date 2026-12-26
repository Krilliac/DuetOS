// Host tests for the NT VM syscall back ends in kernel/syscall/syscall.cpp:
// the SYS_VM_ALLOCATE / SYS_VM_FREE / SYS_VM_PROTECT switch-case bodies and
// the kNtVmMaxRangeBytes cap, extracted verbatim from the shipping TU by the
// fu-vm block in tests/host/CMakeLists.txt. The address-space, process and
// Win32 region-tracker calls they make are modelled here; the page model's
// protect primitive applies the real mm/address_space.h sticky-W^X
// predicates exactly as AddressSpaceProtectUserPage does.
//
// Covers (w3a-h10): the untracked SYS_VM_FREE page-loop bound, the
// STATUS_CONFLICTING_ADDRESSES refusal, straddling-range refusals, OutFault,
// free_type validation, the foreign (kCapDebug) tracked path and the caller
// it hands the tracker, unaligned-base page coverage, and RW -> RX on an
// untracked allocation.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "proc/debug_access_policy.h"
#include "proc/process.h"
#include "subsystems/win32/vmap_syscall.h"

#include <array>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <vector>

namespace
{

using duetos::u32;
using duetos::u64;

struct Reservation
{
    u64 lo = 0;
    u64 hi = 0;
    u64 token = 0;
    bool active = false;
};

struct TrackedRange
{
    u64 lo = 0;
    u64 hi = 0;
};

struct TrackerCall
{
    const duetos::core::Process* caller = nullptr;
    const duetos::core::Process* target = nullptr;
    u64 base = 0;
    u64 size = 0;
    u64 arg = 0; // free_type or new protection
};

constexpr u64 kFaultUserVa = 0xDEAD0000ULL;
constexpr u64 kForeignHandle = 0x44ULL;

struct HostModel
{
    std::map<const duetos::mm::AddressSpace*, std::map<u64, u64>> ptes; // page va -> pte flags
    std::map<const duetos::mm::AddressSpace*, std::vector<Reservation>> reservations;
    std::map<u64, std::array<duetos::u8, 4096>> frames;
    u64 next_frame = 0x100000ULL;
    u64 next_token = 1;
    u64 next_mmap = 0x50000000ULL;
    u64 unmap_calls = 0;
    u64 protect_calls = 0;
    u64 no_access_protect_calls = 0;
    u64 fail_protect_va = 0;
    u64 fail_no_access_protect_va = 0;
    u64 denials = 0;
    duetos::core::Process* current = nullptr;
    duetos::core::Process* foreign = nullptr;
    std::set<const duetos::core::Process*> terminating;
    std::map<const duetos::core::Process*, std::set<u32>> caps;
    std::map<const duetos::core::Process*, std::vector<TrackedRange>> tracked;
    duetos::subsystems::win32::Win32VmapTrackedResult tracked_result =
        duetos::subsystems::win32::Win32VmapTrackedResult::Ok;
    std::vector<TrackerCall> free_calls;
    std::vector<TrackerCall> protect_tracker_calls;

    void Reset() { *this = HostModel{}; }

    bool InTracked(const duetos::core::Process* p, u64 va) const
    {
        const auto it = tracked.find(p);
        if (it == tracked.end())
            return false;
        for (const auto& r : it->second)
        {
            if (va >= r.lo && va < r.hi)
                return true;
        }
        return false;
    }
};

HostModel g_m;

} // namespace

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}

Process* CurrentProcess()
{
    return g_m.current;
}

bool ProcessHasCap(const Process* process, Cap cap)
{
    const auto it = g_m.caps.find(process);
    return it != g_m.caps.end() && it->second.contains(static_cast<u32>(cap));
}

u64 RecordSandboxDenial(Cap)
{
    ++g_m.denials;
    return 0;
}

// The production subset rule (proc/debug_access_policy.h) over the model's
// caps; effective == ceiling here.
bool ProcessMayDebug(const Process* caller, const Process* target)
{
    if (caller == nullptr || target == nullptr)
        return false;
    if (caller == target)
        return true;
    const auto bits = [](const Process* p)
    {
        u64 b = 0;
        const auto it = g_m.caps.find(p);
        if (it != g_m.caps.end())
        {
            for (const u32 c : it->second)
                b |= 1ULL << c;
        }
        return b;
    };
    const u64 c = bits(caller);
    const u64 t = bits(target);
    return DebugAccessAllowed(c, c, t, t, 1ULL << static_cast<u32>(kCapDebug));
}

Process* ProcessLookupWin32ProcessHandleRetained(Process*, u64 handle, bool*)
{
    return handle == kForeignHandle ? g_m.foreign : nullptr;
}

void ProcessRelease(Process*) {}

ScopedProcessRuntimeAccess::ScopedProcessRuntimeAccess(Process* process)
    : m_process(g_m.terminating.contains(process) ? nullptr : process)
{
}

ScopedProcessRuntimeAccess::~ScopedProcessRuntimeAccess() = default;

bool ProcessReserveMmapRange(Process*, u64 size_bytes, u64* base_out)
{
    *base_out = g_m.next_mmap;
    g_m.next_mmap += size_bytes;
    return true;
}

UserAbiWordStatus ProcessCopyUserAbiWordTo(const Process*, void* user_dst, u64 value)
{
    if (reinterpret_cast<u64>(user_dst) == kFaultUserVa)
        return UserAbiWordStatus::Fault;
    std::memcpy(user_dst, &value, sizeof(value));
    return UserAbiWordStatus::Ok;
}
} // namespace duetos::core

namespace duetos::subsystems::win32
{
bool Win32VmapRangeOverlapsTracked(const core::Process* proc, u64 lo, u64 hi)
{
    const auto it = g_m.tracked.find(proc);
    if (it == g_m.tracked.end())
        return false;
    for (const auto& r : it->second)
    {
        if (lo < r.hi && r.lo < hi)
            return true;
    }
    return false;
}

Win32VmapTrackedResult Win32VmapFreeTracked(core::Process* proc, u64 base_va, u64 size_bytes, u64 free_type)
{
    if (!g_m.InTracked(proc, base_va))
        return Win32VmapTrackedResult::NotTracked;
    g_m.free_calls.push_back(TrackerCall{nullptr, proc, base_va, size_bytes, free_type});
    return g_m.tracked_result;
}

Win32VmapTrackedResult Win32VmapProtectTracked(const core::Process* caller, core::Process* proc, u64 base_va,
                                               u64 size_bytes, u64 new_prot, u64)
{
    if (!g_m.InTracked(proc, base_va))
        return Win32VmapTrackedResult::NotTracked;
    g_m.protect_tracker_calls.push_back(TrackerCall{caller, proc, base_va, size_bytes, new_prot});
    return g_m.tracked_result;
}

u32 Win32ProtFromUserPte(u64 pte)
{
    if ((pte & mm::kPageUser) == 0)
        return 0x01u;
    const bool writable = (pte & mm::kPageWritable) != 0;
    if ((pte & mm::kPageNoExecute) == 0)
        return writable ? 0x40u : 0x20u;
    return writable ? 0x04u : 0x02u;
}
} // namespace duetos::subsystems::win32

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    const u64 paddr = g_m.next_frame;
    g_m.next_frame += kPageSize;
    g_m.frames[paddr].fill(0xA5); // non-zero so the handler's zero-fill is observable
    return paddr;
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}

void FreeFrame(PhysAddr frame)
{
    g_m.frames.erase(frame);
}

void* PhysToVirt(PhysAddr phys)
{
    return g_m.frames.at(phys).data();
}

bool AddressSpaceReserveUserRange(AddressSpace* as, u64 lo, u64 hi, AddressSpaceReservationToken* out_token)
{
    for (const auto& r : g_m.reservations[as])
    {
        if (r.active && lo < r.hi && r.lo < hi)
            return false;
    }
    for (const auto& [va, pte] : g_m.ptes[as])
    {
        (void)pte;
        if (va >= lo && va < hi)
            return false;
    }
    const u64 tok = g_m.next_token++;
    g_m.reservations[as].push_back(Reservation{lo, hi, tok, true});
    *out_token = AddressSpaceReservationToken(as, tok);
    return true;
}

bool AddressSpaceMapReservedUserPage(AddressSpace* as, const AddressSpaceReservationToken& token, u64 virt, PhysAddr,
                                     u64 flags)
{
    for (const auto& r : g_m.reservations[as])
    {
        if (r.active && r.token == token.value_ && virt >= r.lo && virt < r.hi)
        {
            // Same sticky stamping as MapOwnedUserPage.
            g_m.ptes[as][virt] = UserPteStickyFlagsForMap(flags) | kPagePresent;
            return true;
        }
    }
    return false;
}

bool AddressSpaceCommitUserReservation(AddressSpace* as, const AddressSpaceReservationToken& token, u64 lo, u64 hi)
{
    for (auto& r : g_m.reservations[as])
    {
        if (r.active && r.token == token.value_ && r.lo == lo && r.hi == hi)
        {
            r.active = false;
            return true;
        }
    }
    return false;
}

bool AddressSpaceReleaseUserReservation(AddressSpace* as, const AddressSpaceReservationToken& token, u64 lo, u64 hi)
{
    for (auto& r : g_m.reservations[as])
    {
        if (r.active && r.token == token.value_ && r.lo == lo && r.hi == hi)
        {
            for (u64 va = lo; va < hi; va += kPageSize)
                g_m.ptes[as].erase(va);
            r.active = false;
            return true;
        }
    }
    return false;
}

bool AddressSpaceUnmapUserPage(AddressSpace* as, u64 virt)
{
    ++g_m.unmap_calls;
    return g_m.ptes[as].erase(virt) != 0;
}

u64 AddressSpaceProbePteRaw(const AddressSpace* as, u64 virt)
{
    const auto as_it = g_m.ptes.find(as);
    if (as_it == g_m.ptes.end())
        return 0;
    const auto it = as_it->second.find(virt);
    return it == as_it->second.end() ? 0 : it->second;
}

// Mirrors AddressSpaceProtectUserPage's policy core: owned present mapping,
// not inside an active reservation, the sticky W^X refusal, then merged flags.
bool AddressSpaceProtectUserPage(AddressSpace* as, u64 virt, u64 new_flags)
{
    ++g_m.protect_calls;
    if (g_m.fail_protect_va != 0 && virt == g_m.fail_protect_va)
        return false;
    for (const auto& r : g_m.reservations[as])
    {
        if (r.active && virt >= r.lo && virt < r.hi)
            return false;
    }
    auto& pages = g_m.ptes[as];
    const auto it = pages.find(virt);
    if (it == pages.end())
        return false;
    if (UserProtectGrantsExecOnEverWritable(it->second, new_flags))
        return false;
    it->second = UserPteMergedFlagsForProtect(it->second, new_flags) | kPagePresent;
    return true;
}

bool AddressSpaceProtectUserPageNoAccess(AddressSpace* as, u64 virt)
{
    ++g_m.no_access_protect_calls;
    if (g_m.fail_no_access_protect_va != 0 && virt == g_m.fail_no_access_protect_va)
        return false;
    for (const auto& r : g_m.reservations[as])
    {
        if (r.active && virt >= r.lo && virt < r.hi)
            return false;
    }
    auto& pages = g_m.ptes[as];
    const auto it = pages.find(virt);
    if (it == pages.end())
        return false;
    const u64 merged = UserPteMergedFlagsForProtect(it->second, kPagePresent | kPageUser | kPageNoExecute);
    it->second = UserPteFlagsForNoAccess(merged | kPagePresent);
    return true;
}

bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (reinterpret_cast<u64>(user_dst) == kFaultUserVa)
        return false;
    std::memcpy(user_dst, kernel_src, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::core
{
namespace
{
#include "fuvm_nt_vm_constants.inc"

void HostSysVmAllocate(arch::TrapFrame* frame)
{
#include "fuvm_case_sys_vm_allocate.inc"
}

void HostSysVmFree(arch::TrapFrame* frame)
{
#include "fuvm_case_sys_vm_free.inc"
}

void HostSysVmProtect(arch::TrapFrame* frame)
{
#include "fuvm_case_sys_vm_protect.inc"
}
} // namespace
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::core;

constexpr u64 kSelf = static_cast<u64>(-1);
constexpr u64 kPage = mm::kPageSize;
constexpr u64 kMemDecommit = 0x4000;
constexpr u64 kMemRelease = 0x8000;
constexpr u64 kStSuccess = 0;
constexpr u64 kStAccessViolation = 0xC0000005ULL;
constexpr u64 kStInvalidHandle = 0xC0000008ULL;
constexpr u64 kStInvalidParameter = 0xC000000DULL;
constexpr u64 kStAccessDenied = 0xC0000022ULL;
constexpr u64 kStNoMemory = 0xC0000017ULL;
constexpr u64 kStConflictingAddresses = 0xC0000018ULL;
constexpr u64 kStProcessIsTerminating = 0xC000010AULL;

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

u64 Alloc(u64 handle, u64 hint, u64 size, u64 protect, u64 user_out)
{
    arch::TrapFrame f{};
    f.rdi = handle;
    f.rsi = hint;
    f.rdx = size;
    f.r8 = protect;
    f.r9 = user_out;
    HostSysVmAllocate(&f);
    return f.rax;
}

u64 Free(u64 handle, u64 base, u64 size, u64 free_type)
{
    arch::TrapFrame f{};
    f.rdi = handle;
    f.rsi = base;
    f.rdx = size;
    f.r10 = free_type;
    HostSysVmFree(&f);
    return f.rax;
}

u64 Protect(u64 handle, u64 base, u64 size, u64 protect, u64 user_old)
{
    arch::TrapFrame f{};
    f.rdi = handle;
    f.rsi = base;
    f.rdx = size;
    f.r10 = protect;
    f.r8 = user_old;
    HostSysVmProtect(&f);
    return f.rax;
}

bool Mapped(const TestProc& tp, u64 va)
{
    return (mm::AddressSpaceProbePteRaw(&tp.as, va) & mm::kPagePresent) != 0;
}

// The untracked SYS_VM_FREE loop has no early exit; before the cap a size just
// under the user-half limit walked ~2^35 pages under vm_transaction_lock.
void TestFreeHugeUntrackedSizeRefusedWithoutWalk()
{
    g_m.Reset();
    auto tp = MakeProc();
    g_m.current = tp->proc.get();
    EXPECT_EQ(Free(kSelf, 0x50000000ULL, 2ULL << 30, kMemRelease), kStInvalidParameter);
    EXPECT_EQ(g_m.unmap_calls, 0u);
    // At the cap the walk is bounded and the call succeeds.
    EXPECT_EQ(Free(kSelf, 0x50000000ULL, kNtVmMaxRangeBytes, kMemRelease), kStSuccess);
    EXPECT_EQ(g_m.unmap_calls, kNtVmMaxRangeBytes / kPage);
    // SYS_VM_ALLOCATE shares the same cap.
    EXPECT_EQ(Alloc(kSelf, 0, kNtVmMaxRangeBytes + 1, 0x04, 0), kStInvalidParameter);
}

void TestFreeArgumentAndAuthorityValidation()
{
    g_m.Reset();
    auto tp = MakeProc();
    auto other = MakeProc();
    g_m.current = tp->proc.get();
    g_m.foreign = other->proc.get();
    g_m.tracked[tp->proc.get()].push_back(TrackedRange{0x60000000ULL, 0x60010000ULL});
    EXPECT_EQ(Free(kSelf, 0x60000000ULL, 0, 0), kStInvalidParameter);
    EXPECT_EQ(Free(kSelf, 0x60000000ULL, 0, kMemDecommit | kMemRelease), kStInvalidParameter);
    EXPECT_EQ(Free(kSelf, 0, kPage, kMemRelease), kStInvalidParameter);
    EXPECT_TRUE(g_m.free_calls.empty());
    EXPECT_EQ(Free(kSelf, 0x50000000ULL, 0, kMemRelease), kStInvalidParameter); // untracked size 0
    EXPECT_EQ(Free(kForeignHandle, 0x60000000ULL, 0, kMemRelease), kStAccessDenied);
    EXPECT_EQ(g_m.denials, 1u);
    g_m.caps[tp->proc.get()].insert(kCapDebug);
    EXPECT_EQ(Free(0x99, 0x60000000ULL, 0, kMemRelease), kStInvalidHandle);
    g_m.terminating.insert(other->proc.get());
    EXPECT_EQ(Free(kForeignHandle, 0x60000000ULL, 0, kMemRelease), kStProcessIsTerminating);
    EXPECT_TRUE(g_m.free_calls.empty());
}

void TestFreeTrackedRoutingAndStraddle()
{
    g_m.Reset();
    auto tp = MakeProc();
    auto other = MakeProc();
    g_m.current = tp->proc.get();
    g_m.foreign = other->proc.get();
    g_m.tracked[tp->proc.get()].push_back(TrackedRange{0x60000000ULL, 0x60010000ULL});
    g_m.tracked[other->proc.get()].push_back(TrackedRange{0x61000000ULL, 0x61010000ULL});
    EXPECT_EQ(Free(kSelf, 0x60000000ULL, 0, kMemRelease), kStSuccess);
    g_m.tracked_result = subsystems::win32::Win32VmapTrackedResult::Failed;
    EXPECT_EQ(Free(kSelf, 0x60001000ULL, kPage, kMemDecommit), kStInvalidParameter);
    EXPECT_EQ(g_m.free_calls.size(), 2u);
    EXPECT_EQ(g_m.free_calls[1].arg, kMemDecommit);
    // Untracked base whose range reaches into the tracked region.
    EXPECT_EQ(Free(kSelf, 0x5FFFF000ULL, 2 * kPage, kMemRelease), kStInvalidParameter);
    EXPECT_EQ(g_m.unmap_calls, 0u);
    // Foreign tracked path, kCapDebug held: the tracker sees the target.
    g_m.caps[tp->proc.get()].insert(kCapDebug);
    g_m.tracked_result = subsystems::win32::Win32VmapTrackedResult::Ok;
    EXPECT_EQ(Free(kForeignHandle, 0x61000000ULL, 0, kMemRelease), kStSuccess);
    EXPECT_EQ(g_m.free_calls.back().target, other->proc.get());
    // kCapDebug is not total: a target holding a cap the caller lacks is
    // refused at use (ProcessMayDebug), never reaches the tracker, and is not
    // counted as a sandbox denial.
    g_m.caps[other->proc.get()].insert(kCapServiceControl);
    const auto free_calls_before = g_m.free_calls.size();
    const auto denials_before = g_m.denials;
    EXPECT_EQ(Free(kForeignHandle, 0x61000000ULL, 0, kMemRelease), kStAccessDenied);
    EXPECT_EQ(g_m.free_calls.size(), free_calls_before);
    EXPECT_EQ(g_m.denials, denials_before);
    // A caller that also holds the target's caps passes again.
    g_m.caps[tp->proc.get()].insert(kCapServiceControl);
    EXPECT_EQ(Free(kForeignHandle, 0x61000000ULL, 0, kMemRelease), kStSuccess);
}

void TestFreeUnalignedBaseCoversTouchedPages()
{
    g_m.Reset();
    auto tp = MakeProc();
    g_m.current = tp->proc.get();
    u64 base = 0;
    EXPECT_EQ(Alloc(kSelf, 0, 2 * kPage, 0x04, reinterpret_cast<u64>(&base)), kStSuccess);
    EXPECT_TRUE(Mapped(*tp, base) && Mapped(*tp, base + kPage));
    // [base + 0xFFF, base + 0x1001) touches both pages.
    EXPECT_EQ(Free(kSelf, base + 0xFFF, 2, kMemDecommit), kStSuccess);
    EXPECT_FALSE(Mapped(*tp, base));
    EXPECT_FALSE(Mapped(*tp, base + kPage));
}

void TestAllocateRefusalsAndRollback()
{
    g_m.Reset();
    auto tp = MakeProc();
    g_m.current = tp->proc.get();
    g_m.tracked[tp->proc.get()].push_back(TrackedRange{0x60000000ULL, 0x60010000ULL});
    // A hint inside a tracked region's reserved-but-uncommitted pages.
    EXPECT_EQ(Alloc(kSelf, 0x60004000ULL, kPage, 0x04, 0), kStConflictingAddresses);
    EXPECT_TRUE(g_m.ptes[&tp->as].empty());
    // A hint over an existing mapping.
    u64 base = 0;
    EXPECT_EQ(Alloc(kSelf, 0, kPage, 0x04, reinterpret_cast<u64>(&base)), kStSuccess);
    EXPECT_EQ(Alloc(kSelf, base, kPage, 0x04, 0), kStConflictingAddresses);
    // Kernel-half hint, zero size, unknown protection.
    EXPECT_EQ(Alloc(kSelf, 0xFFFF800000000000ULL, kPage, 0x04, 0), kStInvalidParameter);
    EXPECT_EQ(Alloc(kSelf, 0, 0, 0x04, 0), kStInvalidParameter);
    EXPECT_EQ(Alloc(kSelf, 0, kPage, 0x03, 0), kStInvalidParameter);
    // A faulting out-pointer unwinds every page it mapped.
    const std::size_t before = g_m.ptes[&tp->as].size();
    EXPECT_EQ(Alloc(kSelf, 0, 3 * kPage, 0x04, kFaultUserVa), kStAccessViolation);
    EXPECT_EQ(g_m.ptes[&tp->as].size(), before);
    // Success path: zero-filled RW+NX pages at the reported base.
    u64 rw = 0;
    EXPECT_EQ(Alloc(kSelf, 0, kPage, 0x40 /* RWX -> RW+NX */, reinterpret_cast<u64>(&rw)), kStSuccess);
    const u64 pte = mm::AddressSpaceProbePteRaw(&tp->as, rw);
    EXPECT_TRUE((pte & mm::kPageWritable) != 0);
    EXPECT_TRUE((pte & mm::kPageNoExecute) != 0);
    bool zeroed = true;
    for (const auto& [paddr, bytes] : g_m.frames)
    {
        (void)paddr;
        for (const auto b : bytes)
            zeroed = zeroed && b == 0;
    }
    EXPECT_TRUE(zeroed);
}

// Untracked W^X + kCapJitCode policy:
//   - Callers without kCapJitCode cannot allocate or protect untracked pages
//     executable (0x10 / 0x20), closing the never-writable RO -> RX gap.
//   - Even with kCapJitCode, sticky kPageUserEverWritable refuses RW -> RX
//     and RW -> RO -> RX laundering.
//   - Foreign executable alloc/protect requires kCapJitCode on BOTH caller
//     and target.
void TestProtectUntrackedRwToRxRefused()
{
    g_m.Reset();
    auto tp = MakeProc();
    auto other = MakeProc();
    g_m.current = tp->proc.get();
    g_m.foreign = other->proc.get();

    // Without kCapJitCode: executable untracked alloc and RO -> RX protect are
    // refused with STATUS_ACCESS_DENIED and counted as sandbox denials.
    u64 rx_denied = 0;
    EXPECT_EQ(Alloc(kSelf, 0, kPage, 0x20, reinterpret_cast<u64>(&rx_denied)), kStAccessDenied);
    EXPECT_EQ(Alloc(kSelf, 0, kPage, 0x10, reinterpret_cast<u64>(&rx_denied)), kStAccessDenied);
    EXPECT_EQ(rx_denied, 0u);
    EXPECT_EQ(g_m.denials, 2u);

    u64 ro_base = 0;
    EXPECT_EQ(Alloc(kSelf, 0, kPage, 0x02, reinterpret_cast<u64>(&ro_base)), kStSuccess);
    g_m.protect_calls = 0;
    EXPECT_EQ(Protect(kSelf, ro_base, kPage, 0x20, 0), kStAccessDenied);
    EXPECT_EQ(Protect(kSelf, ro_base, kPage, 0x10, 0), kStAccessDenied);
    EXPECT_EQ(g_m.protect_calls, 0u);
    EXPECT_EQ(g_m.denials, 4u);
    EXPECT_TRUE((mm::AddressSpaceProbePteRaw(&tp->as, ro_base) & mm::kPageNoExecute) != 0);

    // Grant kCapJitCode: sticky ever-writable STILL blocks RW -> RX and
    // RW -> RO -> RX laundering, while never-writable pages may become RX.
    g_m.caps[tp->proc.get()].insert(kCapJitCode);
    u64 base = 0;
    EXPECT_EQ(Alloc(kSelf, 0, kPage, 0x04, reinterpret_cast<u64>(&base)), kStSuccess);
    EXPECT_EQ(Protect(kSelf, base, kPage, 0x20 /* PAGE_EXECUTE_READ */, 0), kStInvalidParameter);
    EXPECT_TRUE((mm::AddressSpaceProbePteRaw(&tp->as, base) & mm::kPageNoExecute) != 0);
    u32 old = 0;
    EXPECT_EQ(Protect(kSelf, base, kPage, 0x02, reinterpret_cast<u64>(&old)), kStSuccess);
    EXPECT_EQ(old, 0x04u);
    EXPECT_EQ(Protect(kSelf, base, kPage, 0x20, 0), kStInvalidParameter); // RW -> RO -> RX laundering
    EXPECT_TRUE((mm::AddressSpaceProbePteRaw(&tp->as, base) & mm::kPageNoExecute) != 0);
    EXPECT_EQ(Protect(kSelf, ro_base, kPage, 0x20, reinterpret_cast<u64>(&old)), kStSuccess);
    EXPECT_EQ(old, 0x02u);
    EXPECT_EQ(mm::AddressSpaceProbePteRaw(&tp->as, ro_base) & (mm::kPageNoExecute | mm::kPageWritable), 0u);
    u64 rx = 0;
    EXPECT_EQ(Alloc(kSelf, 0, kPage, 0x20, reinterpret_cast<u64>(&rx)), kStSuccess);
    EXPECT_EQ(mm::AddressSpaceProbePteRaw(&tp->as, rx) & (mm::kPageNoExecute | mm::kPageWritable), 0u);

    // Foreign executable alloc/protect: refused if target lacks kCapJitCode
    // (counted as sandbox denials), permitted when both hold kCapJitCode.
    g_m.caps[tp->proc.get()].insert(kCapDebug);
    u64 foreign_ro = 0;
    EXPECT_EQ(Alloc(kForeignHandle, 0, kPage, 0x02, reinterpret_cast<u64>(&foreign_ro)), kStSuccess);
    u64 foreign_rx = 0;
    const u64 denials_before_foreign = g_m.denials;
    EXPECT_EQ(Alloc(kForeignHandle, 0, kPage, 0x20, reinterpret_cast<u64>(&foreign_rx)), kStAccessDenied);
    EXPECT_EQ(Protect(kForeignHandle, foreign_ro, kPage, 0x20, 0), kStAccessDenied);
    EXPECT_EQ(g_m.denials, denials_before_foreign + 2u);
    EXPECT_TRUE((mm::AddressSpaceProbePteRaw(&other->as, foreign_ro) & mm::kPageNoExecute) != 0);
    g_m.caps[other->proc.get()].insert(kCapJitCode);
    EXPECT_EQ(Alloc(kForeignHandle, 0, kPage, 0x20, reinterpret_cast<u64>(&foreign_rx)), kStSuccess);
    EXPECT_EQ(Protect(kForeignHandle, foreign_ro, kPage, 0x20, 0), kStSuccess);
    EXPECT_EQ(mm::AddressSpaceProbePteRaw(&other->as, foreign_ro) & (mm::kPageNoExecute | mm::kPageWritable), 0u);
}

// B6: Multi-page untracked SYS_VM_PROTECT must be atomic against sticky-W^X
// violations (refusing before writing *user_old or mutating page 0) and must
// roll back already-mutated pages on mid-loop protect failures.
void TestProtectUntrackedMultiPageAtomicityAndRollback()
{
    g_m.Reset();
    auto tp = MakeProc();
    g_m.current = tp->proc.get();
    g_m.caps[tp->proc.get()].insert(kCapJitCode);

    // 1. Two adjacent pages: page 0 is never-writable RO, page 1 is RW.
    //    Protecting [page 0, page 1] -> PAGE_EXECUTE_READ (0x20) must fail
    //    in the preliminary probe without writing *user_old or making page 0 RX.
    const u64 pair_base = 0x54000000ULL;
    EXPECT_EQ(Alloc(kSelf, pair_base, kPage, 0x02, 0), kStSuccess);
    EXPECT_EQ(Alloc(kSelf, pair_base + kPage, kPage, 0x04, 0), kStSuccess);
    g_m.protect_calls = 0;
    u32 old_sentinel = 0x5A5A5A5Au;
    EXPECT_EQ(Protect(kSelf, pair_base, 2 * kPage, 0x20, reinterpret_cast<u64>(&old_sentinel)), kStInvalidParameter);
    EXPECT_EQ(g_m.protect_calls, 0u);
    EXPECT_EQ(old_sentinel, 0x5A5A5A5Au);
    EXPECT_TRUE((mm::AddressSpaceProbePteRaw(&tp->as, pair_base) & mm::kPageNoExecute) != 0);
    EXPECT_TRUE((mm::AddressSpaceProbePteRaw(&tp->as, pair_base + kPage) & mm::kPageWritable) != 0);

    // 2. Mid-loop protect failure on page 1 (e.g. borrowed mapping) rolls back
    //    page 0 from RW back to its saved RO protection.
    const u64 rb_base = 0x55000000ULL;
    EXPECT_EQ(Alloc(kSelf, rb_base, 2 * kPage, 0x02, 0), kStSuccess);
    g_m.fail_protect_va = rb_base + kPage;
    EXPECT_EQ(Protect(kSelf, rb_base, 2 * kPage, 0x04, 0), kStInvalidParameter);
    g_m.fail_protect_va = 0;
    EXPECT_EQ(mm::AddressSpaceProbePteRaw(&tp->as, rb_base) & mm::kPageWritable, 0u);
    EXPECT_TRUE((mm::AddressSpaceProbePteRaw(&tp->as, rb_base) & mm::kPageUser) != 0);

    // 3. Mid-loop protect failure on page 1 rolls back page 0 from RW back to
    //    its saved PAGE_NOACCESS (!kPageUser) protection.
    const u64 na_base = 0x56000000ULL;
    EXPECT_EQ(Alloc(kSelf, na_base, kPage, 0x01, 0), kStSuccess);
    EXPECT_EQ(Alloc(kSelf, na_base + kPage, kPage, 0x02, 0), kStSuccess);
    g_m.fail_protect_va = na_base + kPage;
    EXPECT_EQ(Protect(kSelf, na_base, 2 * kPage, 0x04, 0), kStInvalidParameter);
    g_m.fail_protect_va = 0;
    EXPECT_EQ(mm::AddressSpaceProbePteRaw(&tp->as, na_base) & mm::kPageUser, 0u);

    // 4. Unknown upper modifier bits are refused on both ALLOCATE and PROTECT.
    EXPECT_EQ(Alloc(kSelf, 0, kPage, 0x204, 0), kStInvalidParameter);
    EXPECT_EQ(Protect(kSelf, rb_base, kPage, 0x204, 0), kStInvalidParameter);
}

// FL-win32-untracked-noaccess: untracked SYS_VM_ALLOCATE and SYS_VM_PROTECT
// with PAGE_NOACCESS (0x01) must clear kPageUser via
// AddressSpaceProtectUserPageNoAccess (not map/protect RO+NX), reject
// PAGE_GUARD on untracked allocations, unwind cleanly on narrow or out-pointer
// failures, and preserve sticky kPageUserEverWritable across RW -> NOACCESS -> RX.
void TestUntrackedPageNoAccessAllocateAndProtect()
{
    g_m.Reset();
    auto tp = MakeProc();
    g_m.current = tp->proc.get();

    // Untracked SYS_VM_ALLOCATE rejects PAGE_GUARD.
    EXPECT_EQ(Alloc(kSelf, 0, kPage, 0x104, 0), kStInvalidParameter);
    EXPECT_TRUE(g_m.ptes[&tp->as].empty());

    // Untracked PAGE_NOACCESS allocation clears kPageUser on every page without
    // setting kPageUserEverWritable.
    u64 base = 0;
    EXPECT_EQ(Alloc(kSelf, 0, 2 * kPage, 0x01, reinterpret_cast<u64>(&base)), kStSuccess);
    EXPECT_EQ(g_m.no_access_protect_calls, 2u);
    for (u64 i = 0; i < 2; ++i)
    {
        const u64 pte = mm::AddressSpaceProbePteRaw(&tp->as, base + i * kPage);
        EXPECT_TRUE((pte & mm::kPagePresent) != 0);
        EXPECT_TRUE((pte & mm::kPageNoExecute) != 0);
        EXPECT_EQ(pte & mm::kPageUser, 0u);
        EXPECT_EQ(pte & mm::kPageWritable, 0u);
        EXPECT_EQ(pte & mm::kPageUserEverWritable, 0u);
    }

    // Faulting out-pointer on PAGE_NOACCESS alloc unwinds every mapped page.
    const std::size_t before_fault = g_m.ptes[&tp->as].size();
    EXPECT_EQ(Alloc(kSelf, 0, 2 * kPage, 0x01, kFaultUserVa), kStAccessViolation);
    EXPECT_EQ(g_m.ptes[&tp->as].size(), before_fault);

    // Mid-range narrow failure unwinds the entire allocation and never writes *user_out.
    const u64 fail_hint = 0x58000000ULL;
    g_m.fail_no_access_protect_va = fail_hint + kPage;
    u64 out_sentinel = 0xBEEFULL;
    EXPECT_EQ(Alloc(kSelf, fail_hint, 2 * kPage, 0x01, reinterpret_cast<u64>(&out_sentinel)), kStNoMemory);
    g_m.fail_no_access_protect_va = 0;
    EXPECT_EQ(out_sentinel, 0xBEEFULL);
    EXPECT_FALSE(Mapped(*tp, fail_hint));
    EXPECT_FALSE(Mapped(*tp, fail_hint + kPage));

    // Re-protect PAGE_NOACCESS -> PAGE_READWRITE reports OldProtect == 0x01,
    // then PAGE_READWRITE -> PAGE_NOACCESS clears kPageUser while keeping
    // sticky kPageUserEverWritable so a later RX transition (even with kCapJitCode) fails.
    u32 old = 0;
    EXPECT_EQ(Protect(kSelf, base, 2 * kPage, 0x04, reinterpret_cast<u64>(&old)), kStSuccess);
    EXPECT_EQ(old, 0x01u);
    EXPECT_TRUE((mm::AddressSpaceProbePteRaw(&tp->as, base) & (mm::kPageUser | mm::kPageWritable)) ==
                (mm::kPageUser | mm::kPageWritable));
    EXPECT_EQ(Protect(kSelf, base, 2 * kPage, 0x01, reinterpret_cast<u64>(&old)), kStSuccess);
    EXPECT_EQ(old, 0x04u);
    for (u64 i = 0; i < 2; ++i)
    {
        const u64 pte = mm::AddressSpaceProbePteRaw(&tp->as, base + i * kPage);
        EXPECT_TRUE((pte & mm::kPagePresent) != 0);
        EXPECT_EQ(pte & mm::kPageUser, 0u);
        EXPECT_EQ(pte & mm::kPageWritable, 0u);
        EXPECT_TRUE((pte & mm::kPageUserEverWritable) != 0);
    }
    g_m.caps[tp->proc.get()].insert(kCapJitCode);
    EXPECT_EQ(Protect(kSelf, base, 2 * kPage, 0x20, 0), kStInvalidParameter);
    EXPECT_EQ(mm::AddressSpaceProbePteRaw(&tp->as, base) & mm::kPageUser, 0u);
}

void TestProtectUntrackedRangeRules()
{
    g_m.Reset();
    auto tp = MakeProc();
    g_m.current = tp->proc.get();
    g_m.tracked[tp->proc.get()].push_back(TrackedRange{0x60000000ULL, 0x60010000ULL});
    u64 base = 0;
    EXPECT_EQ(Alloc(kSelf, 0, 2 * kPage, 0x04, reinterpret_cast<u64>(&base)), kStSuccess);
    // [base + 0xFFF, base + 0x1001) touches both pages.
    EXPECT_EQ(Protect(kSelf, base + 0xFFF, 2, 0x02, 0), kStSuccess);
    EXPECT_EQ(mm::AddressSpaceProbePteRaw(&tp->as, base + kPage) & mm::kPageWritable, 0u);
    // PAGE_GUARD outside the tracker, a hole, a faulting OldProtect: refused, nothing changed.
    EXPECT_EQ(Protect(kSelf, base, kPage, 0x104, 0), kStInvalidParameter);
    EXPECT_EQ(Protect(kSelf, base, 3 * kPage, 0x04, 0), kStInvalidParameter);
    g_m.protect_calls = 0;
    EXPECT_EQ(Protect(kSelf, base, kPage, 0x04, kFaultUserVa), kStAccessViolation);
    EXPECT_EQ(g_m.protect_calls, 0u);
    // Straddling from untracked into tracked, an over-cap range, a wrapping size.
    EXPECT_EQ(Protect(kSelf, 0x5FFFF000ULL, 2 * kPage, 0x02, 0), kStInvalidParameter);
    EXPECT_EQ(Protect(kSelf, base, kNtVmMaxRangeBytes + kPage, 0x02, 0), kStInvalidParameter);
    EXPECT_EQ(Protect(kSelf, base + 0xFFF, ~u64{0} - 0x800, 0x02, 0), kStInvalidParameter);
    EXPECT_EQ(g_m.protect_calls, 0u);
}

// cl-sec (1): a zero length is STATUS_INVALID_PARAMETER even with an unaligned
// base, whose page-cover rounding would otherwise make it one whole page.
void TestProtectUntrackedZeroSizeRefused()
{
    g_m.Reset();
    auto tp = MakeProc();
    g_m.current = tp->proc.get();
    u64 base = 0;
    EXPECT_EQ(Alloc(kSelf, 0, kPage, 0x04, reinterpret_cast<u64>(&base)), kStSuccess);
    g_m.protect_calls = 0;
    u32 old = 0xA5A5A5A5u;
    EXPECT_EQ(Protect(kSelf, base + 0x10, 0, 0x02, reinterpret_cast<u64>(&old)), kStInvalidParameter);
    EXPECT_EQ(Protect(kSelf, base, 0, 0x02, 0), kStInvalidParameter);
    EXPECT_EQ(g_m.protect_calls, 0u);
    EXPECT_EQ(old, 0xA5A5A5A5u); // nothing delivered
    EXPECT_TRUE((mm::AddressSpaceProbePteRaw(&tp->as, base) & mm::kPageWritable) != 0);
}

void TestProtectTrackedResultsAndForeignCaller()
{
    g_m.Reset();
    auto tp = MakeProc();
    auto other = MakeProc();
    g_m.current = tp->proc.get();
    g_m.foreign = other->proc.get();
    g_m.tracked[tp->proc.get()].push_back(TrackedRange{0x60000000ULL, 0x60010000ULL});
    g_m.tracked[other->proc.get()].push_back(TrackedRange{0x61000000ULL, 0x61010000ULL});
    EXPECT_EQ(Protect(kSelf, 0x60000000ULL, kPage, 0x02, 0), kStSuccess);
    g_m.tracked_result = subsystems::win32::Win32VmapTrackedResult::OutFault;
    EXPECT_EQ(Protect(kSelf, 0x60000000ULL, kPage, 0x02, 0), kStAccessViolation);
    g_m.tracked_result = subsystems::win32::Win32VmapTrackedResult::Failed;
    EXPECT_EQ(Protect(kSelf, 0x60000000ULL, kPage, 0x02, 0), kStInvalidParameter);
    EXPECT_EQ(g_m.protect_tracker_calls.back().caller, tp->proc.get());
    EXPECT_EQ(g_m.protect_tracker_calls.back().target, tp->proc.get());
    EXPECT_EQ(Protect(kForeignHandle, 0x61000000ULL, kPage, 0x20, 0), kStAccessDenied);
    g_m.caps[tp->proc.get()].insert(kCapDebug);
    g_m.tracked_result = subsystems::win32::Win32VmapTrackedResult::Ok;
    EXPECT_EQ(Protect(kForeignHandle, 0x61000000ULL, kPage, 0x20, 0), kStSuccess);
    // The tracker gets the CALLER as well as the target, so it can hold the
    // caller to its own JIT authority (see test_fuvm_vmap_foreign_jit).
    EXPECT_EQ(g_m.protect_tracker_calls.back().caller, tp->proc.get());
    EXPECT_EQ(g_m.protect_tracker_calls.back().target, other->proc.get());
}

} // namespace

int main()
{
    TestFreeHugeUntrackedSizeRefusedWithoutWalk();
    TestFreeArgumentAndAuthorityValidation();
    TestFreeTrackedRoutingAndStraddle();
    TestFreeUnalignedBaseCoversTouchedPages();
    TestAllocateRefusalsAndRollback();
    TestProtectUntrackedRwToRxRefused();
    TestProtectUntrackedMultiPageAtomicityAndRollback();
    TestUntrackedPageNoAccessAllocateAndProtect();
    TestProtectUntrackedRangeRules();
    TestProtectUntrackedZeroSizeRefused();
    TestProtectTrackedResultsAndForeignCaller();
    return ::duetos_host_test::finish_main("fuvm_nt_vm_syscalls");
}
