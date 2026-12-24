#pragma once

#include "mm/high_map.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS physical frame allocator — v0.
 *
 * Hands out 4 KiB frames of physical memory backed by a bitmap. The bitmap
 * itself lives in the first "available" region large enough to hold it that
 * sits above the kernel image (both of which are within the 1 GiB identity
 * map established by boot.S).
 *
 * Scope limits that will be fixed in later commits:
 *   - Not thread-safe. No lock today; SMP bring-up will add a spinlock.
 *   - Linear-scan allocation. Fine for boot + initial kernel plumbing;
 *     a buddy / freelist allocator lands when page-table construction
 *     starts hammering it.
 *
 * Two kinds of memory: "low" is the first 1 GiB, "high" is all RAM above it.
 * Low frames are what devices, page tables, stacks and the kernel heap use, so
 * every entry point returns low frames except AllocateUserFrame, whose callers
 * only ever touch the frame through PhysToVirt or a user mapping.
 *
 * Context: kernel. Init() runs exactly once, after GDT + IDT are online
 * and before anything else asks for physical memory.
 */

namespace duetos::mm
{

using PhysAddr = u64;

inline constexpr u64 kPageSize = 4096;
inline constexpr u64 kPageSizeLog2 = 12;

inline constexpr PhysAddr kNullFrame = 0; // The zero frame is always reserved.

/// Optional physical-layout descriptor supplied by the direct UEFI loader
/// when the kernel image has been physically relocated by a KASLR slide and
/// loader-owned page tables / boot info live outside the linked image span.
struct FrameAllocatorBootLayout
{
    PhysAddr kaslr_slide = 0;
    PhysAddr kernel_phys_base = 0;
    PhysAddr kernel_phys_end = 0;
    PhysAddr kernel_blob_phys_base = 0;
    PhysAddr kernel_blob_phys_end = 0;
    PhysAddr kernel_linked_end_phys = 0;
    PhysAddr uefi_reserved_base = 0;
    PhysAddr uefi_reserved_end = 0;
};

/// Parse the Multiboot2 memory map, place the bitmap, mark reserved regions
/// (kernel image, bitmap itself, Multiboot2 info page, everything below 1 MiB).
void FrameAllocatorInit(uptr multiboot_info_phys);

/// Extended overload that additionally accounts for a physically-slid kernel
/// image and UEFI loader persistent reservations (page tables + boot info).
void FrameAllocatorInit(uptr multiboot_info_phys, const FrameAllocatorBootLayout* layout);

/// Return the kernel-VA of the kernel-owned snapshot of the Multiboot2 info
/// structure, or nullptr if FrameAllocatorInit has not yet captured one (or
/// the bootloader's info_size exceeded the snapshot cap).
///
/// Late-boot consumers (acpi::AcpiInit's FindRsdpInMultiboot, etc.) MUST
/// read through this accessor rather than dereferencing the raw multiboot_info_phys
/// passed at kernel entry. The raw physical page is unreliable past
/// MmFinalizePaging — the 2026-05-24 VBox boot capture (commit 9bc0c84e's
/// FindRsdpInMultiboot diagnostic) showed total_size reading back as
/// 0x80cc79b0 garbage despite the ReserveRange pin, and the walker
/// returning a NULL RSDP that panicked AcpiInit with
/// "no ACPI RSDP tag in Multiboot2 info".
const void* MultibootInfoSnapshot();

/// Size of the snapshot returned by MultibootInfoSnapshot(), in bytes.
/// Zero if no snapshot was captured.
u64 MultibootInfoSnapshotSize();

/// Build the per-NUMA-node frame ranges from `acpi::srat`'s memory-
/// affinity records (subtype 1). Must run after `acpi::srat::SratInit`
/// has parsed the SRAT. Idempotent — re-callable when the SRAT
/// re-reads. On UMA boots (no SRAT records) leaves the per-node
/// table empty and `AllocateFrame` keeps the historical global
/// linear-scan path. Logs one summary line per node to klog.
void FrameAllocatorBuildNumaRanges();

/// Allocate one 4 KiB frame. Returns `Err{ErrorCode::OutOfMemory}` on
/// out-of-memory. On a NUMA-aware boot (SRAT memory-affinity records
/// present), biases the search toward the calling CPU's local node
/// before falling back to the global pool. UMA boots get the historical
/// global linear-scan path verbatim.
core::Result<PhysAddr> AllocateFrame();

/// Allocate a zeroed 4 KiB frame for a user page or a cache. Prefers memory
/// above 1 GiB and falls back to low memory, but leaves the kernel its last
/// 1/16 of that. On a machine without high memory it is AllocateFrame.
/// The frame may lie above 4 GiB: never give its physical address to a device
/// and never use it as a page table. Free it with FreeFrame / PageRefRelease.
/// When no frame is left it first calls the function set below, if the caller
/// may sleep.
core::Result<PhysAddr> AllocateUserFrame();

/// Set the function AllocateUserFrame calls, without the allocator lock, when
/// it has no frame left. mm/reclaim sets it once at boot.
void FrameAllocatorSetUserReclaim(void (*reclaim)());

/// RAM above the low map that FrameAllocatorInit found, as runs the high map
/// can cover. Nothing in them is handed out before the call below.
const HighMapRuns& FrameAllocatorHighRam();

/// Add the frames of FrameAllocatorHighRam() to the pool. Call once, after
/// PhysToVirt can reach them (PagingMapHighMemory does both).
void FrameAllocatorEnableHighMemory();

/// Allocate a 4 KiB frame from a specific NUMA node, falling back
/// to the global pool when the node is exhausted or unknown.
/// `node` is a dense node index in the same namespace as
/// `acpi::srat::SratNodeForApic`. Mostly an internal seam exposed
/// for the boot self-test; production callers go through
/// `AllocateFrame()` and let the per-CPU NUMA hint drive locality.
core::Result<PhysAddr> AllocateFrameNode(u8 node);

/// Allocate a 4 KiB frame whose physical address is strictly less
/// than `max_phys`. Used by per-zone allocation paths to honour
/// DMA-window constraints (e.g. a legacy ISA device wants <16 MiB,
/// most PCIe DMA engines accept <4 GiB). `max_phys == 0` is treated
/// as "no upper bound" and is identical to `AllocateFrame()`.
/// Returns `Err{ErrorCode::OutOfMemory}` if no in-range frame is free.
core::Result<PhysAddr> AllocateFrameInRange(PhysAddr max_phys);

/// Allocate `count` physically-contiguous 4 KiB frames. Returns the
/// base physical address of the run, `Err{ErrorCode::InvalidArgument}`
/// if `count == 0`, or `Err{ErrorCode::OutOfMemory}` if no run of that
/// length is available.
///
/// Used by the kernel heap (which needs a contiguous virtual range backed by
/// the static higher-half direct map) and any future driver that needs a
/// contiguous DMA buffer.
core::Result<PhysAddr> AllocateContiguousFrames(u64 count);

/// `AllocateContiguousFrames` without the warning on a miss, for a caller that
/// goes on to try a smaller run.
core::Result<PhysAddr> TryAllocateContiguousFrames(u64 count);

/// Allocate `count` physically-contiguous 4 KiB frames whose entire run
/// sits strictly below `max_phys`. The contiguous-run sibling of
/// `AllocateFrameInRange`, used by `mm::AllocDmaCoherent` to honour the
/// per-zone DMA window (16 MiB for legacy ISA, 4 GiB for 32-bit-PCIe).
/// `max_phys == 0` is treated as "no upper bound" and is identical to
/// `AllocateContiguousFrames(count)`. Returns `Err{ErrorCode::OutOfMemory}`
/// if no in-range run of that length is free, or
/// `Err{ErrorCode::InvalidArgument}` if `count == 0`.
core::Result<PhysAddr> AllocateContiguousFramesInRange(u64 count, PhysAddr max_phys);

/// Return a previously-allocated frame to the pool.
void FreeFrame(PhysAddr frame);

/// Return a previously-allocated contiguous run of frames to the pool.
/// `base` must be the value returned by AllocateContiguousFrames; `count`
/// must match the original allocation. Mismatched count is a kernel bug —
/// frames outside the original run will be marked free silently.
void FreeContiguousFrames(PhysAddr base, u64 count);

/// Memory counters; cheap enough to read at any time.
///
/// `TotalFrames()` is the RAM this allocator manages and `FreeFramesCount()`
/// the part of it an allocation can get right now, so total - free is memory
/// in use and free / total is a true pressure figure. Neither counts holes in
/// the physical address space (the PCI hole) nor RAM no kernel map reaches.
///
/// `LowTotalFrames()` / `LowFreeFramesCount()` are the part of both below
/// 1 GiB. The kernel can run out of low memory while high memory is free, so
/// a pressure check has to look at them too.
///
/// `UserFramesLeft()` is what AllocateUserFrame may still take: all high frames
/// plus the low ones above the share it leaves to the kernel.
///
/// `InstalledFrames()` is all RAM in the machine, reachable or not. Use it
/// only to tell the user what is fitted, never as a budget.
u64 TotalFrames();
u64 FreeFramesCount();
u64 InstalledFrames();
u64 LowTotalFrames();
u64 LowFreeFramesCount();
u64 UserFramesLeft();
/// Boot-time frame-breakdown counters captured by `FrameAllocatorInit`.
/// `HwReservedFrames()` covers firmware/ACPI/low-1MiB/bitmap/MBI RAM
/// reservations; `KernelImageFrames()` covers the kernel ELF image
/// (`.text`/`.rodata`/`.data`/`.bss` and optional embedded blob).
u64 HwReservedFrames();
u64 KernelImageFrames();
/// Count free 4 KiB frames in the bitmap whose physical address is strictly
/// less than `max_phys` (`max_phys == 0` returns `FreeFramesCount()`).
/// With `max_phys` above 1 GiB that includes high frames, which only
/// `AllocateUserFrame` returns.
u64 FreeFramesInRange(PhysAddr max_phys);
u64 PeakUsedFrames();

/// Flush every per-CPU warm pool back into the global bitmap. Used by
/// the boot self-test to restore deterministic g_free_count semantics
/// after a free sequence, and available to memory-pressure paths that
/// would prefer maximally-coalesced bitmap state at the cost of a
/// slower next allocation. The frame allocator stays usable across the
/// drain — callers see at most a one-allocation latency bubble per
/// CPU as their pool warms back up.
void FrameAllocatorDrainPools();

/// Exercise Allocate / Free / Allocate end-to-end. Intended for use during
/// boot only — prints to COM1 and halts with a [panic] message if anything
/// looks wrong.
void FrameAllocatorSelfTest();

/// NUMA-aware allocator smoke test. On UMA boots (no SRAT memory
/// records) verifies AllocateFrameNode falls back to the global
/// path; on NUMA boots verifies a frame allocated via
/// AllocateFrameNode(<local-node>) lands inside that node's
/// recorded range. Cheap and runs once after
/// FrameAllocatorBuildNumaRanges. Panics on regression.
void FrameAllocatorNumaSelfTest();

/// Test-only OOM injection. After `n_remaining` successful AllocateFrame /
/// AllocateContiguousFrames calls, the next call returns `kNullFrame` as if
/// the pool were exhausted. Decrements per call. Use 0 to disable.
///
/// Used exclusively by the loader-unwind self-tests in
/// `kernel/diag/robustness_selftest.cpp` to drive PE/ELF loaders into
/// every leg of their allocation ladder. Not for production code paths.
void FrameAllocatorSetFailAfter(u64 n_remaining);

/// Read the current value of the fail-after counter. 0 means injection is
/// disabled. Used by the self-tests to assert the injection actually fired.
u64 FrameAllocatorGetFailAfter();

/// Frame counts gathered by one task-scoped accounting window. "Task" is
/// the task that armed the window, in task context (no hardware-IRQ or
/// NMI frame live). "Foreign" is everything else: other tasks on any
/// CPU, and any IRQ/NMI handler, including one that interrupted the
/// arming task. Counts are in 4 KiB frames, taken at the public
/// Allocate*/Free* API, so per-CPU pool traffic and pool drains do not
/// show up. A freed frame the allocator keeps out of circulation (a
/// hardware-poisoned frame) still counts as freed by its caller.
///
/// free_frames_begin / free_frames_end are FreeFramesCount() sampled by
/// Begin and End after draining every per-CPU pool, in the same
/// g_frame_lock critical section as the counters, and every Allocate*/
/// Free* call charges its frames in the critical section that moves the
/// free count. So the counts and the two samples are consistent: an
/// allocation that lowered free_frames_end is always in task_allocated
/// or foreign_allocated, on any CPU count.
struct FrameTaskAccounting
{
    u64 task_allocated;
    u64 task_freed;
    u64 foreign_allocated;
    u64 foreign_freed;
    u64 free_frames_begin;
    u64 free_frames_end;
};

/// Test-only. Open a task-scoped accounting window for the calling task.
/// Returns false (and arms nothing) when there is no current task or a
/// window is already open; at most one window exists at a time.
///
/// Why: FreeFramesCount() is global, so a leak check that diffs it is
/// only sound when nothing else allocates in between. With the
/// scheduler running, any task (or IRQ) can allocate inside the
/// window, even on one CPU, so self-tests use these counts instead.
/// Mirrors the task scoping of FrameAllocatorSetFailAfter.
///
/// Begin drains the per-CPU pools and records free_frames_begin.
///
/// Cost while no window is open: one load and a not-taken branch per
/// successful Allocate*/Free* call, inside the g_frame_lock critical
/// section the call already holds.
bool FrameAllocatorTaskAccountingBegin();

/// Close the window opened by FrameAllocatorTaskAccountingBegin and
/// return its counts, after draining the per-CPU pools and recording
/// free_frames_end. Must be called by the task that opened it.
FrameTaskAccounting FrameAllocatorTaskAccountingEnd();

/// Boot-time self-test for FrameAllocatorSetFailAfter / GetFailAfter.
/// Allocates N frames, injects OOM after one more, asserts the next
/// AllocateFrame returns kNullFrame, then verifies normal allocation
/// resumes after the counter is consumed. Frees everything it allocates.
/// Panics on regression.
void FrameAllocatorOomInjectionSelfTest();

/// Register `frame` as currently in use as a kernel page table.
/// FreeFrame consults this list and panics on any attempt to free a
/// registered PT frame — guarding against stale-pointer bugs that
/// would otherwise corrupt kernel-half page tables and triple-fault
/// the box.
///
/// SplitPsPage and similar paging-internals call this immediately
/// after AllocateFrame returns the frame they install at PD level.
/// The list is fixed-size; once full, registration becomes a no-op
/// (the guard simply doesn't catch frees of late-registered tables).
void FrameAllocatorRegisterKernelPt(PhysAddr frame);

/// True if `frame` was registered via FrameAllocatorRegisterKernelPt
/// and not subsequently unregistered. Used by FreeFrame to spot
/// stale-pointer frees of kernel page-table frames.
bool FrameAllocatorIsRegisteredKernelPt(PhysAddr frame);

} // namespace duetos::mm
