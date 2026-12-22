#pragma once

// mm_as_host_world.h -- mm_host_world.h plus what the production
// mm/address_space.cpp needs: one CPU that never loads a user address space, a
// current task, no KPTI, and no page cache behind the mappings. Register the
// test with host_as_world() in CMakeLists.txt; include this in the test only.

// mm_host_world.h has no current task; address-space edits need one.
#include "sched/sched.h"
#define CurrentTask WorldCurrentTaskUnused
#include "mm_host_world.h"
#undef CurrentTask

#include "arch/x86_64/kpti.h"
#include "arch/x86_64/smp.h"
#include "cpu/critical.h"
#include "cpu/ipi_call.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page_cache.h"
#include "mm/page_ref.h"
#include "mm/paging.h"

#include <functional>

namespace as_world
{
inline duetos::u32& CriticalDepth()
{
    static duetos::u32 depth = 0;
    return depth;
}

// Runs each time the task under test gives up the CPU: what other tasks do
// meanwhile.
inline std::function<void()>& OnTaskWaits()
{
    static std::function<void()> hook;
    return hook;
}

inline duetos::u64& Ticks()
{
    static duetos::u64 ticks = 1;
    return ticks;
}

inline void TaskWaits()
{
    ++Ticks();
    if (!OnTaskWaits())
    {
        duetos::core::Panic("test", "the task waits for something nobody will do");
    }
    OnTaskWaits()();
}
} // namespace as_world

namespace duetos::core
{
// The serial trace is on, as in a debug kernel: the breadcrumbs run too.
LogLevel GetLogThreshold()
{
    return LogLevel::Debug;
}
} // namespace duetos::core

namespace duetos::sched
{
Task* CurrentTask()
{
    return reinterpret_cast<Task*>(0x1000);
}
bool CurrentTaskOwnsInternalMutex()
{
    return false;
}
void SchedYield()
{
    as_world::TaskWaits();
}
void SchedSleepTicks(u64)
{
    as_world::TaskWaits();
}
u64 SchedNowTicks()
{
    return as_world::Ticks();
}
} // namespace duetos::sched

namespace duetos::cpu
{
PerCpu* CurrentCpu()
{
    alignas(PerCpu) static unsigned char bytes[sizeof(PerCpu)]{};
    return reinterpret_cast<PerCpu*>(bytes);
}
bool BspInstalled()
{
    return true;
}
void CriticalEnter()
{
    ++as_world::CriticalDepth();
}
void CriticalExit()
{
    --as_world::CriticalDepth();
}
u32 CriticalNesting()
{
    return as_world::CriticalDepth();
}
bool IpiCallOne(u32, IpiCallFn, void*, bool)
{
    core::Panic("test", "no peer CPU exists");
}
} // namespace duetos::cpu

extern "C"
{
    duetos::u8 g_kpti_pcid = 0;
}

namespace duetos::arch
{
bool KptiActive()
{
    return false;
}
u64 KptiTrampPml4e()
{
    return 0;
}
void KptiSelfTestOnRoot(const u64*) {}
cpu::PerCpu* SmpGetPercpu(u32)
{
    return nullptr;
}
u32 SmpCpuIdLimit()
{
    return 1;
}
} // namespace duetos::arch

namespace duetos::mm
{
u64* BootPml4Virt()
{
    alignas(4096) static u64 root[512]{};
    return root;
}
PhysAddr BootPml4Phys()
{
    core::Panic("test", "the test never switches address spaces");
}
bool PageRefShare(PhysAddr)
{
    return false;
}
void PageRefRelease(PhysAddr frame)
{
    FreeFrame(frame);
}
u32 PageRefSharers(PhysAddr)
{
    return 0;
}
void PageCacheFileRetain(PageCacheFile*) {}
void PageCacheFileRelease(PageCacheFile*) {}
bool PageCacheFileWritable(const PageCacheFile*)
{
    return false;
}
u64 PageCacheFileSize(const PageCacheFile*)
{
    return 0;
}
u64 PageCacheFileTruncateSeq(const PageCacheFile*)
{
    return 0;
}
void PageCacheSetMappingCallbacks(const PageCacheMappingCallbacks*) {}
bool PageCacheSubscribeMapping(PageCacheFile*, void*)
{
    return false;
}
void PageCacheUnsubscribeMapping(PageCacheFile*, void*) {}
PageCacheGetStatus PageCacheGetPageWithSeq(PageCacheFile*, u64, bool, PhysAddr*, bool*, u64*)
{
    return PageCacheGetStatus::NoMemory;
}
void PageCacheDropIdlePastEof(PageCacheFile*) {}
void PageCacheNoteFrameDirty(PhysAddr) {}
i64 PageCacheWriteback(PageCacheFile*)
{
    return 0;
}
} // namespace duetos::mm

namespace as_world
{
inline constexpr duetos::u64 kUserRw =
    duetos::mm::kPagePresent | duetos::mm::kPageUser | duetos::mm::kPageWritable | duetos::mm::kPageNoExecute;

inline duetos::mm::AddressSpace* BootAddressSpace()
{
    mm_world::UseQ35Map(512);
    duetos::mm::FrameAllocatorInit(mm_world::InfoPhys());
    duetos::mm::KernelHeapInit();
    auto as = duetos::mm::AddressSpaceCreate(duetos::mm::kFrameBudgetTrusted);
    EXPECT_TRUE(as.has_value());
    return as.value();
}
} // namespace as_world
