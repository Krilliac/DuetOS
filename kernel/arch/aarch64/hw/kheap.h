#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 kernel heap: size-class slab allocator over the PMM.
 *
 * Small requests (<= 2048 bytes) come from one of eight power-of-two size
 * classes (16..2048 B). Each slab is one 4 KiB frame reached through the
 * direct map: a 128-byte header (magic, class, in-use count, allocation
 * bitmap, partial-list links) followed by equally sized objects. Larger
 * requests take a contiguous frame run with the same 128-byte header; the
 * pointer handed out is run base + 128. Either way the header is the page
 * the pointer lies in (`ptr & ~4095`), so free needs no lookup table.
 *
 * Alignment: every object is 16-byte aligned (mm/kheap.h kHeapAlignment);
 * classes >= 64 B and large blocks are 64-byte aligned.
 *
 * Ownership: the heap owns its frames; a slab whose last object is freed
 * goes straight back to the PMM, as does a large block. Memory is not
 * zeroed. The arch-neutral mm::KMalloc / mm::KFree (mm/kheap.h) are
 * implemented on top of this for aarch64.
 *
 * Concurrency: one IrqSpinLock per size class (guards that class's
 * partial list and the headers/bitmaps of its slabs), so CPUs allocating
 * different sizes never contend; large blocks take no heap lock at all
 * (PMM lock only; the header magic is retired with an atomic exchange).
 * Statistics are relaxed atomics (a snapshot is not mutually consistent
 * while other CPUs allocate). Callable from any CPU, thread or IRQ
 * context; never sleeps. Lock order: class lock -> PMM lock. Hot path:
 * header lookup by masking, <= 4 bitmap words scanned per allocation, no
 * PMM call unless a class has no partial slab. Free reads the slab header
 * (magic, class) unlocked to pick the class lock, then re-validates
 * everything under it. GAP: no per-CPU magazines (a hot single class
 * still serialises).
 *
 * Misuse (a pointer this heap did not hand out, a double free) panics.
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u64 kHeapMaxSlabObject = 2048;
inline constexpr u32 kHeapClassCount = 8;

enum class HeapPtrCheck : u8
{
    kLiveSlab = 0, // allocated slab object
    kLiveLarge,    // allocated large block
    kNotHeap,      // no heap header in the page, or not an object start
    kFree,         // slab object that is currently free
};

struct HeapStats
{
    u64 slab_pages;   // slab frames currently held
    u64 large_blocks; // large blocks currently live
    u64 large_frames; // frames held by large blocks
    u64 live_objects; // slab objects currently allocated
    u64 total_allocs; // lifetime
    u64 total_frees;  // lifetime
    u64 peak_slab_pages;
};

void* HeapAlloc(u64 bytes);
void HeapFree(void* ptr);
HeapPtrCheck HeapCheck(const void* ptr);
HeapStats HeapGetStats();

/// Allocation/free storm across every size class plus a large block;
/// verifies data integrity, interleaved frees, pointer verdicts and that
/// the PMM free count returns to its baseline. Prints the [heap] line.
bool HeapSelfTest();

/// Every online CPU allocates, fills, verifies and frees objects across
/// all size classes concurrently (one pinned thread per CPU). Needs the
/// scheduler and SMP. Prints the [heap] per-class-locks line.
bool HeapSmpSelfTest();

/// IrqSpinLock semantics on this CPU: IRQs masked while held (no timer
/// tick lands during a hold of several tick periods, the pending one
/// fires after), DAIF restored exactly (masked-before stays masked),
/// TryLock. Requires the timer tick running and IRQs enabled. Prints the
/// [spinlock] line.
bool SpinLockSelfTest();

} // namespace duetos::arch::aarch64::hw
