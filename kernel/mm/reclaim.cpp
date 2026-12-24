/*
 * DuetOS - memory reclaim: implementation. See reclaim.h for the contract.
 */

#include "mm/reclaim.h"

#include "core/panic.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sched/sched.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/traps.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#endif

namespace duetos::mm
{

namespace
{

constexpr u32 kMaxShrinkers = 8;
constexpr u64 kUserFrameBatchBytes = 1024 * 1024; // one shortage pays for the next 256 pages

// Watermarks, as a share of the frames below 1 GiB. The low one lies above the
// 1/16 that AllocateUserFrame leaves to the kernel, so the thread starts before
// user pages are refused.
constexpr u64 kLowWatermarkDivisor = 12;
constexpr u64 kHighWatermarkDivisor = 8;

constinit Shrinker g_shrinkers[kMaxShrinkers] = {};
constinit u32 g_shrinker_count = 0;
constinit u64 g_freed_bytes = 0;
constinit bool g_background_paused = false;

#if defined(DUETOS_HOST_TEST)
bool MaySleepHere()
{
    return true;
}
#else
// Interrupts being off does not say no: syscalls run with IF=0 and may sleep.
bool MaySleepHere()
{
    if (!cpu::BspInstalled() || sched::CurrentTask() == nullptr || cpu::CriticalNesting() != 0 ||
        arch::HardIrqNestDepth() != 0 || arch::NmiIstNestDepth() != 0)
    {
        return false;
    }
    return cpu::CurrentCpu()->held_locks_count == 0;
}

void ReclaimThread(void*)
{
    for (;;)
    {
        sched::SchedSleepTicks(ReclaimNextLookTicks(ReclaimToHighWatermark()));
    }
}
#endif

// Give empty kernel heap memory and the CPUs' frame pools back. What a cache
// kept on the heap reaches the frame allocator only through this.
void DrainHeap()
{
    KernelHeapDrainBins();
    FrameAllocatorDrainPools();
}

// Ask the caches, one after the other and round after round, until `missing`
// says 0 or a whole round freed nothing. `missing(freed)` gets the bytes freed
// so far and returns how many more the caller needs. Returns the bytes freed.
template <typename Missing> u64 ReclaimUntil(bool low_only, Missing missing)
{
    if (!MaySleepHere())
    {
        return 0;
    }
    const u64 heap_before = KernelHeapStatsRead().pool_bytes;
    u64 cache_bytes = 0;
    DrainHeap(); // empty memory first: nobody has to rebuild that
    u64 want = missing(cache_bytes);
    const u32 count = __atomic_load_n(&g_shrinker_count, __ATOMIC_ACQUIRE);
    for (bool progress = true; progress && want != 0;)
    {
        progress = false;
        for (u32 i = 0; i < count && want != 0; ++i)
        {
            const u64 freed = (g_shrinkers[i].count() != 0) ? g_shrinkers[i].scan({want, low_only}) : 0;
            if (freed == 0)
            {
                continue;
            }
            KLOG_DEBUG_S("mm/reclaim", "shrunk", "cache", g_shrinkers[i].name);
            KLOG_DEBUG_V("mm/reclaim", "  bytes", freed);
            cache_bytes += freed;
            progress = true;
            DrainHeap();
            want = missing(cache_bytes);
        }
    }
    // What the heap gave back may be the same memory, so it counts only when it
    // is more.
    const u64 heap_after = KernelHeapStatsRead().pool_bytes;
    const u64 heap_bytes = (heap_before > heap_after) ? heap_before - heap_after : 0;
    const u64 total = (heap_bytes > cache_bytes) ? heap_bytes : cache_bytes;
    __atomic_fetch_add(&g_freed_bytes, total, __ATOMIC_RELAXED);
    return total;
}

// Bytes missing until `frames` free frames make up a whole batch.
u64 MissingToBatch(u64 frames)
{
    const u64 bytes = frames * kPageSize;
    return (bytes < kUserFrameBatchBytes) ? kUserFrameBatchBytes - bytes : 0;
}

// Bytes missing up to 1/divisor of low memory, for the scarcer kind. The same
// size is asked of all memory together: with 8 GiB, 128 MiB free is plenty.
ReclaimRequest Shortage(u64 divisor)
{
    const u64 want = LowTotalFrames() / divisor;
    const u64 low = LowFreeFramesCount();
    const u64 all = FreeFramesCount();
    if (all < want)
    {
        return {(want - all) * kPageSize, false};
    }
    return {(low < want) ? (want - low) * kPageSize : 0, true};
}

// AllocateUserFrame calls this, without its lock, when no frame is left.
void ReclaimForUserFrame()
{
    (void)ReclaimUntil(/*low_only=*/false, [](u64) { return MissingToBatch(UserFramesLeft()); });
}

} // namespace

void ReclaimRegister(const Shrinker& shrinker)
{
    KASSERT(g_shrinker_count < kMaxShrinkers, "mm/reclaim", "too many shrinkers");
    g_shrinkers[g_shrinker_count] = shrinker;
    __atomic_store_n(&g_shrinker_count, g_shrinker_count + 1, __ATOMIC_RELEASE);
}

void ReclaimStart()
{
    FrameAllocatorSetUserReclaim(&ReclaimForUserFrame);
#if !defined(DUETOS_HOST_TEST)
    if (!sched::SchedCreate(ReclaimThread, nullptr, "kreclaim").created)
    {
        KLOG_WARN("mm/reclaim", "could not start kreclaim; memory is reclaimed only when an allocation fails");
    }
#endif
}

u64 ReclaimRun(const ReclaimRequest& request)
{
    if (request.bytes == 0)
    {
        return 0;
    }
    return ReclaimUntil(request.low_only,
                        [&request](u64 freed) { return (freed < request.bytes) ? request.bytes - freed : 0; });
}

bool ReclaimToHighWatermark()
{
    if (__atomic_load_n(&g_background_paused, __ATOMIC_RELAXED) || Shortage(kLowWatermarkDivisor).bytes == 0)
    {
        return true;
    }
    // Every pass that continues has freed something, so this ends.
    for (;;)
    {
        const ReclaimRequest missing = Shortage(kHighWatermarkDivisor);
        if (missing.bytes == 0)
        {
            return true;
        }
        if (ReclaimRun(missing) == 0)
        {
            return false;
        }
    }
}

u64 ReclaimNextLookTicks(bool useful)
{
    constexpr u64 kNearTicks = 25;        // 250 ms
    constexpr u64 kPlentyTicks = 100;     // 1 s; an allocation that finds nothing reclaims by itself
    constexpr u64 kExhaustedTicks = 1000; // 10 s
    if (!useful)
    {
        return kExhaustedTicks;
    }
    return (Shortage(kHighWatermarkDivisor).bytes == 0) ? kPlentyTicks : kNearTicks;
}

void ReclaimIfNoLowFrame()
{
    if (LowFreeFramesCount() == 0)
    {
        (void)ReclaimUntil(/*low_only=*/true, [](u64) { return MissingToBatch(LowFreeFramesCount()); });
    }
}

void* KMallocReclaim(u64 bytes)
{
    void* p = KMalloc(bytes);
    if (p == nullptr && bytes != 0 && bytes < KernelHeapLimitBytes()) // more than that never fits
    {
        // The freed bytes may lie in pieces, so only the allocation itself can
        // tell whether they are enough.
        (void)ReclaimUntil(/*low_only=*/true,
                           [&p, bytes](u64)
                           {
                               p = KMalloc(bytes);
                               return (p != nullptr) ? 0 : bytes;
                           });
    }
    return p;
}

u64 ReclaimFreedBytes()
{
    return __atomic_load_n(&g_freed_bytes, __ATOMIC_RELAXED);
}

void ReclaimSetBackgroundPaused(bool paused)
{
    __atomic_store_n(&g_background_paused, paused, __ATOMIC_RELAXED);
}

} // namespace duetos::mm
