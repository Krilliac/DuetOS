#pragma once

#include "util/types.h"

/*
 * DuetOS kernel heap — v0.
 *
 * A first-fit + coalescing freelist allocator over segments: runs of
 * contiguous frames taken from the physical frame allocator and used through
 * the higher-half direct map. Boot takes one small segment. When a request does
 * not fit, KMalloc adds another, up to KernelHeapLimitBytes(). A grown segment
 * goes back to the frame allocator when all of it is free; one is kept spare
 * so that a load that hovers around the edge does not take and return frames
 * on every call.
 *
 * Small allocations (1..512 B) are routed to per-size SlabCaches once
 * KMallocSlabRoutingInit() runs — O(1) alloc/free with the classic
 * first-fit walk as fallback. See kernel/mm/kmalloc_route.h for the
 * pure routing/discrimination logic and its hosted unit test.
 *
 * Scope limits that will be fixed in later commits:
 *   - A segment is physically contiguous, so one allocation can be no larger
 *     than the longest free run of frames.
 *   - First fit, not best fit (above the routed 512 B ceiling). Fine for the
 *     allocation mix the kernel makes today.
 *   - 32-byte header per classic allocation (16 B route header on routed
 *     ones). Payload alignment is 16 bytes (enough for any scalar or
 *     pointer; SSE/AVX state lives in per-thread save areas allocated
 *     separately).
 *
 * Context: kernel. Init runs once after FrameAllocatorInit. KMalloc/KFree
 * are IRQ-safe and SMP-safe: a recursive irqsave spinlock guards the
 * freelist, size-class bins and segment list (see g_kheap_lock in kheap.cpp),
 * and the route caches use irq-safe slab mode. Frames are taken and returned
 * outside that lock; the lock order is heap lock, then frame lock.
 */

namespace duetos::mm
{

/// Minimum payload alignment guaranteed by KMalloc. Doubles as the unit of
/// rounding on requested sizes — KMalloc(7) and KMalloc(16) both consume the
/// same 16-byte payload slot.
inline constexpr u64 kHeapAlignment = 16;

/// Heap taken at boot and never given back. An idle desktop uses about 1 MiB.
inline constexpr u64 kKernelHeapInitialBytes = 16ULL * 1024 * 1024;

/// Smallest amount the heap normally grows by.
inline constexpr u64 kKernelHeapStepBytes = 8ULL * 1024 * 1024;

/// The heap may grow at least this far on every machine. Leaves room for large
/// Win32 PE read buffers (~24 MiB) next to the side-by-side DLL file cache
/// (`loader::SxsCacheBudgetBytes`, 80 MiB at this limit).
inline constexpr u64 kKernelHeapMinLimitBytes = 128ULL * 1024 * 1024;

struct KernelHeapStats
{
    u64 pool_bytes;         // heap memory held now, including all chunk headers
    u64 limit_bytes;        // most the pool may grow to; the base for "percent used"
    u64 used_bytes;         // sum of allocated chunk sizes (incl. headers)
    u64 free_bytes;         // sum of free chunk sizes (incl. headers, including binned)
    u64 alloc_count;        // lifetime KMalloc calls that returned non-null
    u64 free_count;         // lifetime KFree calls that did anything
    u64 largest_free_run;   // largest contiguous free chunk on the main freelist
    u64 free_chunk_count;   // number of nodes on the freelist (fragmentation, excludes bins)
    u64 binned_chunk_count; ///< Chunks currently parked in size-class bins (also "free").
    u64 bin_alloc_hits;     ///< Allocations satisfied by a size-class bin (no freelist walk).
    u64 bin_free_hits;      ///< Frees absorbed by a size-class bin (no coalesce).

    // KMalloc small-allocation slab routing (kmalloc_route.h). The
    // routed byte gauges count whole slab objects (16 B route header
    // + class payload + 16 B trailer canary), i.e. the honest cost,
    // and live INSIDE used_bytes (slabs are KMalloc-backed) — they
    // are a breakdown, not an addition.
    u64 routed_alloc_count;       ///< Lifetime KMalloc calls satisfied by a route cache.
    u64 routed_free_count;        ///< Lifetime KFree calls returned to a route cache.
    u64 routed_live_bytes;        ///< Bytes in routed objects currently handed out.
    u64 routed_cached_free_bytes; ///< Bytes parked free in route caches (freelists + magazines).
};

/// System-wide physical memory breakdown combining the PMM frame allocator
/// and the kernel heap pool so UIs (Top Strip, Task Manager, System Monitor,
/// Desktop Gadgets) report honest live usage rather than counting the free
/// part of the heap as "used RAM".
///
/// Exact partition invariant:
///   hw_reserved_bytes + kernel_image_bytes + heap_used_bytes +
///   heap_cached_bytes + direct_pages_bytes + free_frames_bytes == total_bytes
/// (up to any sub-page rounding when pool_bytes is not page-aligned).
struct SystemMemoryStats
{
    u64 installed_bytes;    ///< All RAM fitted (InstalledFrames * 4 KiB). Not part of the partition.
    u64 total_bytes;        ///< RAM the PMM can hand out (TotalFrames * 4 KiB).
    u64 hw_reserved_bytes;  ///< Firmware/BIOS/UEFI/ACPI/low-1MiB/MMIO/bitmap reservations.
    u64 kernel_image_bytes; ///< Kernel ELF (.text/.rodata/.data/.bss + optional blob).
    u64 heap_pool_bytes;    ///< Frames the kheap holds now.
    u64 heap_used_bytes;    ///< Live bytes allocated inside kheap (excl. cached slab free).
    u64 heap_cached_bytes;  ///< Free reusable bytes inside kheap freelist/bins/slab caches.
    u64 direct_pages_bytes; ///< Direct PMM allocations (FB shadow/backdrop, stacks, DMA, user pages).
    u64 free_frames_bytes;  ///< Unallocated PMM frames (FreeFramesCount * 4 KiB).
    u64 active_used_bytes;  ///< Live RAM in use: kernel_image + heap_used + direct_pages.
    u64 available_bytes;    ///< Reclaimable/free RAM: free_frames + heap_cached.
};

/// Pure freestanding calculation of `SystemMemoryStats` from raw PMM frame
/// counts and a `KernelHeapStats` snapshot. Host-testable with zero globals.
[[nodiscard]] constexpr SystemMemoryStats ComputeSystemMemoryStats(u64 total_frames, u64 free_frames,
                                                                   u64 hw_reserved_frames, u64 kernel_image_frames,
                                                                   const KernelHeapStats& heap) noexcept
{
    constexpr u64 kPageBytes = 4096ULL;
    const u64 total_bytes = total_frames * kPageBytes;
    const u64 free_frames_bytes = free_frames * kPageBytes;
    const u64 hw_reserved_bytes = hw_reserved_frames * kPageBytes;
    const u64 kernel_image_bytes = kernel_image_frames * kPageBytes;

    const u64 heap_pool_bytes = heap.pool_bytes;
    const u64 cached_slab =
        (heap.routed_cached_free_bytes <= heap.used_bytes) ? heap.routed_cached_free_bytes : heap.used_bytes;
    const u64 heap_used_bytes = heap.used_bytes - cached_slab;
    const u64 heap_cached_bytes = heap.free_bytes + cached_slab;

    const u64 pmm_allocated_bytes = (total_bytes > free_frames_bytes) ? (total_bytes - free_frames_bytes) : 0ULL;
    const u64 fixed_bytes = hw_reserved_bytes + kernel_image_bytes + heap_pool_bytes;
    const u64 direct_pages_bytes = (pmm_allocated_bytes > fixed_bytes) ? (pmm_allocated_bytes - fixed_bytes) : 0ULL;

    const u64 active_used_bytes = kernel_image_bytes + heap_used_bytes + direct_pages_bytes;
    const u64 available_bytes = free_frames_bytes + heap_cached_bytes;

    return SystemMemoryStats{
        .installed_bytes = total_bytes,
        .total_bytes = total_bytes,
        .hw_reserved_bytes = hw_reserved_bytes,
        .kernel_image_bytes = kernel_image_bytes,
        .heap_pool_bytes = heap_pool_bytes,
        .heap_used_bytes = heap_used_bytes,
        .heap_cached_bytes = heap_cached_bytes,
        .direct_pages_bytes = direct_pages_bytes,
        .free_frames_bytes = free_frames_bytes,
        .active_used_bytes = active_used_bytes,
        .available_bytes = available_bytes,
    };
}

/// Snapshot of system-wide physical + heap memory breakdown.
SystemMemoryStats SystemMemoryStatsRead();

/// Take the first segment from the physical frame allocator and seed the
/// freelist. Panics on failure — boot can't continue without a heap.
void KernelHeapInit();

/// Most memory the heap may hold: a quarter of usable RAM, and at least
/// kKernelHeapMinLimitBytes. Keeps a runaway user of the heap from taking the
/// whole machine. 0 before KernelHeapInit.
u64 KernelHeapLimitBytes();

/// Allocate `bytes` of memory aligned to kHeapAlignment, growing the heap if
/// needed. Returns nullptr if the heap is at its limit or no run of free frames
/// is long enough. `bytes == 0` returns nullptr.
void* KMalloc(u64 bytes);

/// Release a pointer previously returned by KMalloc. nullptr is a no-op.
/// Coalesces with adjacent free chunks. Calling KFree on a pointer not from
/// KMalloc, or double-freeing, is a kernel bug and triggers a panic.
void KFree(void* ptr);

/// Snapshot of allocator state. Cheap (O(freelist length + bin chunks)).
KernelHeapStats KernelHeapStatsRead();

/// Panic-path variant for the BSOD: never blocks. Tries the heap lock with
/// a bounded spin and returns false if a peer holds it (it may be an
/// NMI-halted CPU that will never release) or this CPU already holds it
/// (the freelist may be mid-update). The route-cache gauges
/// (routed_live_bytes, routed_cached_free_bytes) are left zero because
/// reading them takes each slab cache's own lock.
bool KernelHeapStatsTryRead(KernelHeapStats* out);

/// Push every chunk currently parked in a size-class bin back onto the
/// main coalescing freelist, then give every wholly free grown segment
/// (the spare one too) back to the frame allocator. After this returns,
/// the bin fast path is empty for every size class — the next round of size-class alloc/free
/// activity warms it up again. Used by the self-test (so the
/// "everything coalesced back" invariant is checkable after small-size
/// allocations) and available to memory-pressure paths that prefer
/// fewer free chunks at the cost of a slower next allocation.
void KernelHeapDrainBins();

/// Build the eight per-size SlabCaches (irq-safe mode) behind KMalloc
/// small-allocation routing, then enable routing. After this returns,
/// KMalloc(1..512) is satisfied O(1) from a route cache (classic
/// first-fit path remains the fallback when a cache can't grow) and
/// KFree discriminates routed pointers via the u64 word at ptr-16.
/// Call once; panics if any cache fails to create — routing half-
/// initialised would be worse than not at all.
void KMallocSlabRoutingInit();

/// Memory-pressure helper: give the route caches' empty slabs back to the
/// heap, keeping one per cache (see SlabCacheTrim). Invoked by
/// KernelHeapDrainBins so existing reclaim call sites cover both layers.
/// No-op before KMallocSlabRoutingInit.
void KMallocRouteDrain();

/// Boot self-test for the routing layer: per-class route + header
/// verification, LIFO reuse + poison visibility, the 512/513 routing
/// boundary, counter round-trips, and trailer-canary tamper
/// detection. Panics on failure; emits a PASS sentinel on success.
void KMallocRouteSelfTest();

/// One row of the heap-leak ranking — a (caller RIP, bytes outstanding,
/// allocation count) tuple. The reporter sorts descending by `bytes`.
struct HeapLeakEntry
{
    u64 caller_rip; ///< `__builtin_return_address(0)` captured at KMalloc time.
    u64 bytes;      ///< Sum of live allocation payload+header sizes from this RIP.
    u64 count;      ///< Number of live allocations from this RIP.
};

/// Walk the heap in chunk-size steps and aggregate live chunks by their
/// recorded `caller_rip`. Writes up to `out_capacity` entries into `out`,
/// sorted descending by `bytes`. Returns the number of distinct RIPs
/// observed (clipped to `out_capacity`); if more distinct RIPs exist
/// than capacity, the ones below the cutoff are silently dropped.
///
/// Coverage note: slab-routed allocations (<= 512 B) don't appear as
/// chunks — their slab BLOCKS attribute to the slab grower's RIP, so
/// this ranking covers >512 B allocations plus aggregate slab growth.
/// Routed objects do record a caller RIP in their route header; a
/// routed-object walker is a follow-up if small-object leaks ever
/// dominate (KernelHeapStats.routed_live_bytes is the cheap tell).
///
/// Takes the kheap's freelist invariants as gospel — does NOT acquire a
/// lock today (kheap is single-CPU at v0). Cheap O(N_chunks); the
/// aggregation table is fixed-size (`out_capacity`) so worst-case is
/// O(N_chunks * out_capacity) compares. Safe to call from any kernel
/// task context.
u32 KernelHeapTopAllocators(HeapLeakEntry* out, u32 out_capacity);

/// Exercise allocate / free / coalesce end-to-end. Prints to COM1 and panics
/// on any inconsistency. Intended for use during boot only.
void KernelHeapSelfTest();

} // namespace duetos::mm
