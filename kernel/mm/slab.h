#pragma once

#include "util/types.h"

/*
 * DuetOS — slab allocator, v0.
 *
 * WHAT
 *   A fixed-size object allocator sitting on top of `kheap`.
 *   Each `SlabCache` hands out objects of one size from a chain
 *   of "slabs" (large blocks carved into a freelist of equal-
 *   sized objects). Alloc / Free are O(1) pointer manipulations
 *   on a per-cache freelist.
 *
 * WHY
 *   The kheap is a first-fit + coalescing freelist with a 16-
 *   byte header per allocation. Hot-path callers that allocate
 *   many objects of one size (Task structs, slot ring entries,
 *   work-pool items, packet buffers) pay:
 *     - 16 B of header per object,
 *     - O(N) freelist scan worst case,
 *     - external fragmentation as the size mix shifts.
 *   A slab cache gives the same workload:
 *     - 0 B header per object (size is implicit from the cache),
 *     - O(1) alloc / free (pop / push the cache's freelist),
 *     - zero internal fragmentation within the size class.
 *
 *   Slabs come from the kheap via `KMalloc`, so the kheap is
 *   still the single source of bytes. Slab is a layer that
 *   trades amortised kheap calls (one per N objects) for
 *   per-object speed.
 *
 * SHAPE
 *   - One `SlabCache` per object size. Multiple callers of the
 *     same size share a cache by construction — the cache pointer
 *     IS the size identity.
 *   - Each underlying slab is a `kSlabBytes`-byte block from
 *     `KMalloc`, sliced into `kSlabBytes / obj_size` objects.
 *     The block boundary is bookkeeping only — alloc / free walk
 *     a single global freelist that spans every slab in the
 *     cache.
 *   - Caches shrink only when asked: `SlabCacheTrim` gives wholly
 *     free slabs back to the kheap, keeping one for the next
 *     burst. The memory-pressure drain calls it. Alloc and free
 *     never look for empty slabs, so they stay O(1).
 *
 * THREADING
 *   Each cache has a slow-path lock guarding the global freelist +
 *   slab chain, AND a per-CPU "magazine" that caches a small pool
 *   of recently-freed objects on the running CPU. The fast path
 *   (alloc when the magazine has objects, free when the magazine
 *   has room) only disables IRQs — no slow-path lock, no cross-CPU
 *   traffic. The slow path (magazine empty on alloc, magazine full
 *   on free) takes the cache's slow-path lock and bulk-refills or
 *   bulk-drains so the next ~kMagazineSize/2 ops on this CPU stay
 *   on the fast path.
 *
 *   The slow-path lock comes in two modes, picked at Create time:
 *     - Default (`SlabCacheCreate`): a sleeping `sched::Mutex`.
 *       Cache operations are then safe from any kernel context
 *       that can take a sleeping mutex — NOT from IRQ context.
 *     - IRQ-safe (`SlabCacheCreateIrqSafe`): a `sync::SpinLock`
 *       (irqsave). Cache operations are then safe from any kernel
 *       context, including IRQ handlers — matching the kheap that
 *       backs the slabs (KMalloc/KFree are IRQ-safe). The KMalloc
 *       small-allocation route caches use this mode so routing
 *       never downgrades KMalloc's IRQ-safety.
 *
 * SCOPE LIMITS (v0)
 *   - No object constructor / destructor. Objects are returned
 *     uninitialised; callers placement-new if they need it.
 *   - KMalloc integration exists but lives in the kheap, not here:
 *     KMallocSlabRoutingInit (kernel/mm/kheap.cpp) routes small
 *     KMalloc calls (<= 512 B) through eight pre-built irq-safe
 *     caches; see kernel/mm/kmalloc_route.h. The slab layer itself
 *     stays policy-free — it doesn't know it's being routed to.
 *   - Magazine size is fixed (kMagazineSize). Adaptive sizing
 *     based on cache miss rate is a future tuning knob.
 */

namespace duetos::mm
{

struct SlabCache;

/// Default per-slab block size. Sized so the kheap header is
/// negligible (< 0.1%) and so a 64 B object yields 256 free
/// slots per slab — a comfortable batch size for the typical
/// driver / IPC workload spike.
inline constexpr u64 kSlabBytes = 16 * 1024;

/// Allocate a `SlabCache` that hands out objects of size
/// `obj_size`, padded out to `alignment`. `alignment` must be a
/// power of two in `[8, 256]`; `obj_size` must be `> 0` and
/// `≤ kSlabBytes / 2` (so each slab fits at least two objects —
/// otherwise the kheap allocation pattern beats the slab).
/// `name` is borrowed for diagnostics; storage must outlive the
/// cache.
///
/// Returns nullptr on invalid arguments or allocation failure.
SlabCache* SlabCacheCreate(const char* name, u32 obj_size, u32 alignment);

/// As `SlabCacheCreate`, but the cache's slow path serialises on an
/// irqsave `sync::SpinLock` instead of a sleeping `sched::Mutex`, so
/// `SlabAlloc` / `SlabFree` on the returned cache are safe from IRQ
/// context (and from pre-scheduler boot code). The cost: slow-path
/// contention burns CPU instead of sleeping. Use for caches that
/// must match KMalloc's IRQ-safety (the kmalloc route caches);
/// default to `SlabCacheCreate` everywhere else.
SlabCache* SlabCacheCreateIrqSafe(const char* name, u32 obj_size, u32 alignment);

/// Free every slab the cache holds, then the cache struct
/// itself. The caller is responsible for ensuring no live
/// allocations remain — `SlabCacheDestroy` panics if the
/// `obj_in_use` counter is non-zero, since freeing the backing
/// slabs would invalidate every outstanding pointer.
void SlabCacheDestroy(SlabCache* c);

/// Allocate one object from the cache. O(1) when the cache's
/// freelist is non-empty; O(K) (K = objects per slab) when a
/// fresh slab has to be carved. Returns nullptr if the
/// underlying `KMalloc(kSlabBytes)` fails.
///
/// IMPORTANT: the returned object's payload contains the freed-
/// object poison pattern (`kSlabFreedObjectPoison`), not zeros.
/// Callers that need a clean object must either initialise every
/// field before any other kernel code reads it, or use
/// `SlabAllocZeroed`. See `wiki/security/Linux-CVE-Audit.md`
/// class E (Dirty-Pipe root cause was a missed flag-zero on a
/// freshly-allocated `pipe_buffer`).
void* SlabAlloc(SlabCache* c);

/// `SlabAlloc` then `memset` the returned object to zero. Same
/// failure semantics (nullptr on backing-slab exhaustion). Use
/// this for any object whose semantics include a "default state"
/// the caller depends on — flag-style fields, refcount, pointer
/// members that must be null on first use.
void* SlabAllocZeroed(SlabCache* c);

/// Return `obj` to the cache. Must have been returned by
/// `SlabAlloc` on the SAME cache; the slab allocator does not
/// validate cross-cache frees (the cost would dwarf the
/// allocation). nullptr is a no-op.
void SlabFree(SlabCache* c, void* obj);

/// Push every object cached in the CALLING CPU's magazine back onto
/// the cache's global freelist. Memory-pressure helper: magazined
/// objects are already free, this just consolidates them where any
/// CPU's slow path can reach them. nullptr is a no-op.
void SlabCacheDrainLocalMagazine(SlabCache* c);

/// Push every object cached in ALL CPUs' per-CPU magazines back onto
/// the cache's global freelist. Each CPU's magazine is protected by its
/// own irqsave spinlock and drained one CPU at a time without nesting
/// against the cache slow-path lock, then the collected batch is spliced
/// onto the global freelist under the slow-path lock. Safe on SMP and
/// from IRQ context for irq-safe caches. Returns total objects drained
/// (0 on nullptr or already-empty magazines).
u64 SlabCacheDrainAllMagazines(SlabCache* c);

/// Give wholly free slabs back to the kheap, keeping one spare. Drains
/// every CPU's magazine first. Freed objects are checked for writes after
/// free before their slab goes, exactly as SlabAlloc would have done.
/// Walks the cache's whole freelist (once per 64 slabs) under the slow-path
/// lock: a memory-pressure call, not a hot path. Must not be called with the
/// kheap lock held (lock order is cache, then kheap). Safe from IRQ context
/// for irq-safe caches. Returns the number of slabs released; nullptr is a
/// no-op.
u64 SlabCacheTrim(SlabCache* c);

struct SlabStats
{
    u64 obj_size;
    u64 objects_per_slab;
    u64 slabs;          ///< Slabs the cache holds now.
    u64 obj_in_use;     ///< Currently allocated, awaiting SlabFree.
    u64 obj_free;       ///< In a slab but not currently allocated (global freelist + magazines).
    u64 alloc_count;    ///< Lifetime SlabAlloc calls that returned non-null.
    u64 free_count;     ///< Lifetime SlabFree calls that did anything.
    u64 magazine_alloc; ///< Subset of alloc_count satisfied from a per-CPU magazine.
    u64 magazine_free;  ///< Subset of free_count absorbed by a per-CPU magazine.
};

/// Cheap diagnostic snapshot. Racy under concurrent activity —
/// for human-readable shell commands, not for caller decisions.
SlabStats SlabCacheStatsRead(const SlabCache* c);

/// Boot-time self-test. Creates a cache, runs alloc / free /
/// re-alloc round-trips that span multiple slabs, asserts the
/// LIFO ordering invariant (last-freed object is the next
/// allocation), then destroys the cache. Also exercises an
/// IRQ-safe-mode cache (spinlock slow path) through the same
/// alloc / LIFO / destroy contract. Panics on any mismatch.
void SlabSelfTest();

} // namespace duetos::mm
