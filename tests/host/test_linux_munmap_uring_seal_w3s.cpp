// SPDX-License-Identifier: MIT
//
// Hosted regression test for triage finding S10 (wave 3, lane w3s-a3):
// munmap(2) over an io_uring ring mapping must do the mseal(2) check and the
// io_uring ring teardown inside ONE VM transaction, check first.
//
// Before the fix the Linux dispatcher checked LinuxIsRangeSealed outside any
// lock, tore the ring down with IoUringUnmapRange (only g_io_uring_lock held)
// and only then entered DoMunmap's VM transaction. A sibling thread's mseal
// landing between the pre-check and the teardown left the ring unmapped while
// munmap returned -EPERM. DoMunmap now owns all three steps.
//
// Compiled verbatim from the production source via host_kernel_function:
//   - DoMunmap, PageUp, ReleaseJitPages, UnmapOwnedPages (kernel/subsystems/linux/syscall_mm.cpp)
// The VM transaction (ScopedProcessRuntimeAccess), the seal table, the
// io_uring map table and the address space are recording fakes, so the test
// can observe what runs under the transaction and inject a sibling mseal at
// the moment the transaction is admitted.

#include "host_test_helper.h"

#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "subsystems/linux/syscall_internal.h"

#include <cstring>

namespace
{
constexpr duetos::u64 kRingBase = 0x10000000ULL;
constexpr duetos::u64 kRingLen = 3 * 4096ULL;

duetos::core::Process g_proc_storage;
duetos::mm::AddressSpace* const g_as = reinterpret_cast<duetos::mm::AddressSpace*>(0x1000);
duetos::core::Process* g_current = nullptr;

bool g_runtime_admits = true;       // false models a process past Published
bool g_vm_locked = false;           // ScopedProcessRuntimeAccess currently held
int g_vm_admissions = 0;            // successful admissions
bool g_seal_lands_on_admit = false; // a sibling mseal(2) completes just before admission
bool g_sealed = false;              // seal state of [kRingBase, kRingBase + kRingLen)

int g_seal_checks = 0;
int g_seal_checks_unlocked = 0;
int g_uring_calls = 0;
int g_uring_calls_unlocked = 0;
int g_uring_calls_before_seal_check = 0;
duetos::u64 g_uring_addr = 0;
duetos::u64 g_uring_len = 0;
bool g_ring_mapped = true;
bool g_ring_busy = false;
int g_memfd_calls = 0;
int g_page_unmaps = 0;

void Reset()
{
    std::memset(static_cast<void*>(&g_proc_storage), 0, sizeof(g_proc_storage));
    g_proc_storage.pid = 42;
    g_proc_storage.as = g_as;
    g_current = &g_proc_storage;
    g_runtime_admits = true;
    g_vm_locked = false;
    g_vm_admissions = 0;
    g_seal_lands_on_admit = false;
    g_sealed = false;
    g_seal_checks = 0;
    g_seal_checks_unlocked = 0;
    g_uring_calls = 0;
    g_uring_calls_unlocked = 0;
    g_uring_calls_before_seal_check = 0;
    g_uring_addr = 0;
    g_uring_len = 0;
    g_ring_mapped = true;
    g_ring_busy = false;
    g_memfd_calls = 0;
    g_page_unmaps = 0;
}

bool OverlapsRing(duetos::u64 addr, duetos::u64 len)
{
    return addr < kRingBase + kRingLen && kRingBase < addr + len;
}
} // namespace

namespace duetos::core
{
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
Process* CurrentProcess()
{
    return g_current;
}
ScopedProcessRuntimeAccess::ScopedProcessRuntimeAccess(Process* p) : m_process(p)
{
    // DoMseal records its seal under this same transaction, so a sibling
    // mseal can only complete strictly before admission or after release.
    if (g_seal_lands_on_admit)
        g_sealed = true;
    if (!g_runtime_admits)
    {
        m_process = nullptr;
        return;
    }
    g_vm_locked = true;
    ++g_vm_admissions;
}
ScopedProcessRuntimeAccess::~ScopedProcessRuntimeAccess()
{
    Unlock();
}
void ScopedProcessRuntimeAccess::Unlock()
{
    if (m_process == nullptr)
        return;
    g_vm_locked = false;
    m_process = nullptr;
}
} // namespace duetos::core

namespace duetos::fs
{
i64 IoUringUnmapRange(core::Process* p, u64 addr, u64 len)
{
    ++g_uring_calls;
    if (!g_vm_locked)
        ++g_uring_calls_unlocked;
    if (g_seal_checks == 0)
        ++g_uring_calls_before_seal_check;
    g_uring_addr = addr;
    g_uring_len = len;
    if (p == g_current && OverlapsRing(addr, len) && g_ring_mapped)
    {
        if (g_ring_busy)
            return -16; // a kernel write lease covers a ring page
        g_ring_mapped = false;
        return static_cast<i64>(kRingLen / 4096ULL);
    }
    return 0;
}
} // namespace duetos::fs

namespace duetos::mm
{
i64 AddressSpaceUnmapFileRange(AddressSpace*, u64, u64)
{
    return 0;
}
bool AddressSpaceTrySnapshotUserRegionSummary(const AddressSpace*, AddressSpaceUserRegionSummary* out)
{
    // Ring frames are borrowed, not AS regions: the region summary is empty.
    *out = AddressSpaceUserRegionSummary{};
    return true;
}
u64 AddressSpaceUnmapOwnedRange(AddressSpace*, u64, u64, u64*)
{
    ++g_page_unmaps;
    return 0; // the ring's frames are borrowed and already gone
}
} // namespace duetos::mm

namespace duetos::subsystems::linux
{
void LinuxCgroupUnchargePidMemoryClamped(u32, u64) {}
} // namespace duetos::subsystems::linux

namespace duetos::subsystems::linux::internal
{
bool LinuxIsRangeSealed(u64 pid, u64 addr, u64 len)
{
    ++g_seal_checks;
    if (!g_vm_locked)
        ++g_seal_checks_unlocked;
    return pid == g_proc_storage.pid && g_sealed && OverlapsRing(addr, len);
}
duetos::i64 g_memfd_unmap_rc = 0;

i64 MemfdUnmapRange(core::Process*, u64, u64)
{
    ++g_memfd_calls;
    return g_memfd_unmap_rc;
}

namespace
{
#include "lmus_page_up.inc"
#include "lmus_release_jit_pages.inc"
#include "lmus_unmap_owned_pages.inc"
} // namespace

#include "lmus_do_munmap.inc"
} // namespace duetos::subsystems::linux::internal

using duetos::subsystems::linux::internal::DoMunmap;
using duetos::subsystems::linux::internal::kEINVAL;
using duetos::subsystems::linux::internal::kEPERM;
using duetos::subsystems::linux::internal::kESRCH;

int main()
{
    // 1. Unsealed ring: the teardown runs inside the VM transaction, after the
    //    seal check, over the page-aligned range. (Old DoMunmap never tore the
    //    ring down: the dispatcher did it outside the transaction.)
    Reset();
    {
        const duetos::i64 rv = DoMunmap(kRingBase, kRingLen - 100);
        EXPECT_EQ(rv, 0);
        EXPECT_EQ(g_uring_calls, 1);
        EXPECT_EQ(g_uring_calls_unlocked, 0);
        EXPECT_EQ(g_uring_calls_before_seal_check, 0);
        EXPECT_EQ(g_seal_checks_unlocked, 0);
        EXPECT_EQ(g_uring_addr, kRingBase);
        EXPECT_EQ(g_uring_len, kRingLen);
        EXPECT_TRUE(!g_ring_mapped);
        EXPECT_TRUE(!g_vm_locked);
    }

    // 2. A sibling thread's mseal lands just before the transaction is
    //    admitted (the old pre-check window). munmap must refuse with -EPERM
    //    and leave the ring mapped: never "ring gone, munmap said EPERM".
    Reset();
    g_seal_lands_on_admit = true;
    {
        const duetos::i64 rv = DoMunmap(kRingBase, kRingLen);
        EXPECT_EQ(rv, kEPERM);
        EXPECT_EQ(g_uring_calls, 0);
        EXPECT_TRUE(g_ring_mapped);
        EXPECT_EQ(g_memfd_calls, 0);
        EXPECT_EQ(g_page_unmaps, 0);
        EXPECT_TRUE(!g_vm_locked);
    }

    // 3. Ring already sealed: the dispatcher no longer pre-checks, so
    //    DoMunmap's in-transaction check alone must refuse it.
    Reset();
    g_sealed = true;
    {
        const duetos::i64 rv = DoMunmap(kRingBase, kRingLen);
        EXPECT_EQ(rv, kEPERM);
        EXPECT_EQ(g_seal_checks, 1);
        EXPECT_EQ(g_seal_checks_unlocked, 0);
        EXPECT_EQ(g_uring_calls, 0);
        EXPECT_TRUE(g_ring_mapped);
    }

    // 4. A process past Published (runtime admission refused) tears nothing
    //    down.
    Reset();
    g_runtime_admits = false;
    {
        const duetos::i64 rv = DoMunmap(kRingBase, kRingLen);
        EXPECT_EQ(rv, kESRCH);
        EXPECT_EQ(g_uring_calls, 0);
        EXPECT_TRUE(g_ring_mapped);
    }

    // 5. Argument errors fail before the transaction and tear nothing down.
    Reset();
    {
        EXPECT_EQ(DoMunmap(kRingBase + 1, kRingLen), kEINVAL);
        EXPECT_EQ(DoMunmap(kRingBase, 0), kEINVAL); // Linux: zero length is -EINVAL
        EXPECT_EQ(g_vm_admissions, 0);
        EXPECT_EQ(g_uring_calls, 0);
        EXPECT_TRUE(g_ring_mapped);
    }

    // 6. A range that misses the ring still runs the (no-op) teardown under
    //    the transaction and leaves the ring alone.
    Reset();
    {
        const duetos::i64 rv = DoMunmap(kRingBase + kRingLen, 4096);
        EXPECT_EQ(rv, 0);
        EXPECT_EQ(g_uring_calls, 1);
        EXPECT_EQ(g_uring_calls_unlocked, 0);
        EXPECT_TRUE(g_ring_mapped);
    }

    // 7. A negative MemfdUnmapRange return (e.g. -EBUSY or -ENOMEM on split
    //    exhaustion) propagates out of DoMunmap without tearing down user pages.
    Reset();
    duetos::subsystems::linux::internal::g_memfd_unmap_rc = -16; // -EBUSY
    {
        const duetos::i64 rv = DoMunmap(kRingBase + kRingLen, 4096);
        EXPECT_EQ(rv, -16);
        EXPECT_EQ(g_memfd_calls, 1);
        EXPECT_EQ(g_page_unmaps, 0);
        EXPECT_TRUE(!g_vm_locked);
    }
    duetos::subsystems::linux::internal::g_memfd_unmap_rc = 0;

    // 8. A ring the address space refuses to unmap: munmap says -EBUSY and
    //    leaves the rest of the range alone too.
    Reset();
    g_ring_busy = true;
    {
        const duetos::i64 rv = DoMunmap(kRingBase, kRingLen);
        EXPECT_EQ(rv, -16);
        EXPECT_TRUE(g_ring_mapped);
        EXPECT_EQ(g_memfd_calls, 0);
        EXPECT_EQ(g_page_unmaps, 0);
        EXPECT_TRUE(!g_vm_locked);
    }

    return duetos_host_test::finish_main("linux_munmap_uring_seal_w3s");
}
