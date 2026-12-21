/*
 * DuetOS — physical frame allocator: implementation.
 *
 * Companion to frame_allocator.h — see there for the public API
 * (`AllocateFrame`, `FreeFrame`, `kNullFrame`) and the bitmap-
 * over-Multiboot2-map design.
 *
 * WHAT
 *   Owns the physical-memory bitmap. One bit per 4 KiB frame
 *   (1=free, 0=in-use). The bitmap itself lives in low physical
 *   memory at a frame chosen by the boot path; entries up to
 *   the kernel image's end and through reserved Multiboot2
 *   ranges are marked in-use at init time.
 *
 * HOW
 *   `Init` walks the Multiboot2 memory map, sizes the bitmap,
 *   and marks every (E820 RESERVED | LOADER_CODE | bitmap
 *   itself | kernel image) range as in-use. Allocation is a
 *   first-fit linear scan; free is a single bit clear. The
 *   scan is O(N) on the bitmap which is negligible until we
 *   start carving out user pages in the megabytes — at which
 *   point a buddy-allocator overlay will replace the linear
 *   path for the user-half range.
 *
 *   Diagnostic: `FrameAllocatorDump` walks the bitmap and emits
 *   a free/used summary used by the `mem` shell command.
 */

#include "mm/frame_allocator.h"

#include "mm/multiboot2.h"
#include "mm/page.h"
#include "mm/poison.h"
#include "multiboot2_rust.h"

#include "acpi/acpi.h"
#include "acpi/srat.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h" // HardIrqNestDepth / NmiIstNestDepth for task-scoped accounting
#include "cpu/percpu.h"
#include "cpu/topology.h"
#include "debug/probes.h"
#include "sched/sched.h" // CurrentTask — OOM injection is task-scoped
#include "diag/fix_journal.h"
#include "diag/kdbg.h"
#include "log/klog.h"
#include "core/panic.h"
#include "sync/spinlock.h"
#include "util/debug_assert.h"
#include "util/saturating.h"

// Linker-script symbols. Both are PHYSICAL addresses: the kernel image is
// loaded contiguously starting at 1 MiB and the bitmap reservation needs
// physical frame numbers. The higher-half virtual aliases are irrelevant to
// the allocator — we never dereference these; only take their addresses.
extern "C" char _kernel_start_phys[];
extern "C" char _kernel_end_phys[];
// Installer kernel-ELF embed blob, pinned at phys 32 MiB by the linker
// script (see kernel/arch/x86_64/linker.ld). start==end when the embed
// is OFF — the reservation below is then a no-op.
extern "C" char _kernel_blob_start_phys[];
extern "C" char _kernel_blob_end_phys[];

namespace duetos::mm
{

namespace
{

using arch::Halt;
using arch::SerialWrite;
using arch::SerialWriteHex;

// ---------------------------------------------------------------------------
// Bitmap state. The backing store is a byte array placed dynamically in a
// "Multiboot available" region; only g_bitmap / g_bitmap_frames matter for
// allocation. Bit N == 1 means frame N is in use. Default is "all used" so
// unknown / reserved memory stays allocated.
// ---------------------------------------------------------------------------
constinit u8* g_bitmap = nullptr;
constinit u64 g_bitmap_frames = 0; // number of frames covered
constinit u64 g_bitmap_bytes = 0;
// Highest frame index the allocator will HAND OUT (exclusive). The
// bitmap is sized to the top of RAM so reserved-region bits exist for
// MMIO holes the bootloader didn't describe (e.g. the LAPIC window on
// a >4 GiB box), but every frame actually returned must be reachable
// through the 1 GiB kernel direct map: AllocateFrame* zeroes each
// frame via PhysToVirt before handout, and PhysToVirt panics above
// the direct map. Set once in FrameAllocatorInit; see the init-site
// comment for why this is a clean OOM rather than the old panic.
constinit u64 g_alloc_ceiling_frames = 0;
constinit u64 g_next_hint = 0; // search hint for AllocateFrame
constinit u64 g_free_count = 0;
// RAM the allocator manages: RAM frames below g_alloc_ceiling_frames. Holes in
// the physical address space and RAM above the ceiling are not in it, so
// total - free is always memory something is really using.
constinit u64 g_total_frames = 0;
// All RAM in the machine, including what lies above the ceiling.
constinit u64 g_installed_frames = 0;
constinit u64 g_peak_used_frames = 0;
constinit u64 g_hw_reserved_frames = 0;
constinit u64 g_kernel_image_frames = 0;

// Persistent UEFI/KASLR protected physical ranges recorded at
// `FrameAllocatorInit` so `FreeFrame` panics on any bug attempting to free
// slid kernel/blob frames, the linked VA override window, or loader page
// tables / boot info. All zero on legacy Multiboot2/GRUB boots.
constinit PhysAddr g_linked_override_end_phys = 0;
constinit PhysAddr g_slid_kernel_start_phys = 0;
constinit PhysAddr g_slid_kernel_end_phys = 0;
constinit PhysAddr g_slid_blob_start_phys = 0;
constinit PhysAddr g_slid_blob_end_phys = 0;
constinit PhysAddr g_uefi_reserved_start_phys = 0;
constinit PhysAddr g_uefi_reserved_end_phys = 0;

// Snapshot of the multiboot2 info structure taken in FrameAllocatorInit
// while the bootloader's buffer is still fresh. Late-boot consumers
// (acpi::AcpiInit's FindRsdpInMultiboot, future framebuffer re-walk,
// etc.) read from this kernel-owned copy instead of dereferencing the
// raw multiboot_info_phys, which is unreliable past MmFinalizePaging
// for reasons documented in the init-site comment. 8 KiB cap is well
// above every multiboot2 loader's observed total_size (GRUB ~1 KiB).
// 16 KiB: GRUB ships ~1 KiB, but requesting the EFI64 system-table tag
// (and headroom for other EFI tags) pushes the info structure past the
// old 8 KiB cap; an over-cap MBI loses the snapshot entirely, which also
// degrades the ACPI snapshot consumer, so keep generous headroom.
constinit u8 g_multiboot_info_snapshot[16384] = {};
constinit u64 g_multiboot_info_snapshot_size = 0;

// Cross-CPU mutual exclusion for the shared bitmap + counters +
// NUMA ranges + per-CPU pool array. The bespoke FramePoolIrqOff
// only did `cli`/`sti`, which serialises against IRQ re-entrancy
// on the SAME CPU but gives ZERO exclusion across CPUs — so once
// APs are online two CPUs could double-allocate a frame or corrupt
// the free count. Reentrant so the public entry points can call
// one another (AllocateContiguousFrames -> AllocateFrame, etc.)
// without splitting every function into a *Locked worker. The
// guard is irqsave, so it also subsumes the old FramePoolIrqOff
// re-entrancy protection. Per-CPU lock-free fast paths (the B2
// follow-up) are deferred — correctness first.
constinit sync::SpinLock g_frame_lock{};

// NUMA bias state. Built from SRAT memory-affinity records during
// FrameAllocatorInit (or, if SRAT was parsed AFTER init, lazily on
// first NUMA-aware allocate). Each node carries the union span of
// its memory-affinity records as [start_frame, end_frame_exclusive)
// — the bitmap stays a single global array; only the search start
// position is biased toward locality. Per-node hints round-robin
// inside the span so concurrent CPUs on the same node don't all
// hammer the same bit.
//
// `g_numa_node_count` mirrors `acpi::srat::SratNodeCount()` once
// `FrameAllocatorBuildNumaRanges` has run; zero means "no SRAT
// records, every alloc takes the global linear-scan path"
// (UMA-equivalent behaviour, byte-for-byte the pre-NUMA path).
constinit u64 g_node_start_frame[acpi::srat::kMaxNumaNodes] = {};
constinit u64 g_node_end_frame[acpi::srat::kMaxNumaNodes] = {};
constinit u64 g_node_hint[acpi::srat::kMaxNumaNodes] = {};
constinit u8 g_numa_node_count = 0;

// Test-only OOM injection. Set via FrameAllocatorSetFailAfter; each
// successful Allocate* path decrements. When zero is reached the
// next Allocate* returns kNullFrame and the counter stays at 0
// (further injection requires another SetFailAfter call). 0 disables.
constinit u64 g_fail_after = 0;

// The task that armed the OOM injection. g_fail_after alone is GLOBAL and is
// consumed on the shared allocation path, so once SMP started working a peer
// CPU could absorb an injection meant for the arming test. On 2026-08-03 the
// ELF unwind self-test armed a failure and a concurrent AllocateKernelStack
// swallowed it: the box panicked with "AllocateKernelStack failed for kernel
// stack" while the test itself reported "ElfLoad returned ok despite OOM",
// both in the same instant. Scope the injection to the arming task so
// unrelated allocations on other CPUs are never perturbed by a test.
constinit sched::Task* g_fail_after_task = nullptr;

// True iff an injection is armed AND this caller is who it was armed for.
bool OomInjectionAppliesHere()
{
    if (__atomic_load_n(&g_fail_after, __ATOMIC_RELAXED) == 0)
    {
        return false;
    }
    sched::Task* armed_for = __atomic_load_n(&g_fail_after_task, __ATOMIC_RELAXED);
    // A null armer means the injection was set before task context existed
    // (early-boot self-tests), where there is no concurrency to protect from.
    return armed_for == nullptr || sched::CurrentTask() == armed_for;
}

// Test-only task-scoped frame accounting (FrameAllocatorTaskAccountingBegin).
// g_acct_task is the window owner, or null when no window is open.
//
// Every field here is written only under g_frame_lock, in the same
// critical section that moves g_free_count: the public Allocate*/Free*
// wrappers hold the lock across the *Unaccounted body AND the charge,
// and Begin/End drain the pools, sample g_free_count and read or reset
// the counters under it too. So any allocation is either wholly inside
// the window (bitmap change and charge both seen by End) or wholly
// outside it. Charging after the unlock instead left a gap (the unlock
// ends with sti, so a pending tick lands exactly there) in which End
// could see the g_free_count drop but not the charge, and report a
// healthy boot as a leak.
//
// g_acct_task uses atomics only so the owner's unlocked KASSERT read in
// End is well defined; it has no concurrent writer while a window is
// open (only Begin, under the lock, writes it while it is null).
constinit sched::Task* g_acct_task = nullptr;
constinit u64 g_acct_task_allocated = 0;
constinit u64 g_acct_task_freed = 0;
constinit u64 g_acct_foreign_allocated = 0;
constinit u64 g_acct_foreign_freed = 0;
constinit u64 g_acct_free_frames_begin = 0;

// Charge `frames` frames to the open accounting window, if any. Called
// once per successful public Allocate*/Free* call (never from the
// internal *Unaccounted helpers, so nested calls are not double
// counted), with g_frame_lock held and therefore IRQs off: the
// classification below cannot be split by a preemption or migration.
// IRQ/NMI context is always foreign: CurrentTask() there is whichever
// task was interrupted, which is not who asked for the frame.
inline void AccountFrames(u64 frames, bool allocated)
{
    sched::Task* const owner = __atomic_load_n(&g_acct_task, __ATOMIC_RELAXED);
    if (owner == nullptr)
    {
        return;
    }
    const bool mine = arch::HardIrqNestDepth() == 0 && arch::NmiIstNestDepth() == 0 && sched::CurrentTask() == owner;
    u64* const counter = mine ? (allocated ? &g_acct_task_allocated : &g_acct_task_freed)
                              : (allocated ? &g_acct_foreign_allocated : &g_acct_foreign_freed);
    *counter += frames;
}

// Per-CPU warm pool. Each CPU caches up to kFramePoolDepth recently-
// freed frames. AllocateFrame's fast path pops from the running CPU's
// pool, skipping the bitmap scan entirely; FreeFrame's fast path
// pushes onto the pool, skipping BitmapMarkFree. Pool entries stay
// bitmap=USED for their entire pool lifetime so a peer CPU walking
// the bitmap can never hand the same frame out twice.
//
// Trade: a fixed memory cap (kFramePoolDepth * acpi::kMaxCpus * 8 B
// = 2 KiB worst case for 32-CPU box) plus up to 8 frames per CPU
// of "cached" memory that doesn't show up in FreeFramesCount() in
// exchange for O(1) alloc/free on the size class that dominates
// kheap and slab churn. The pool can be drained explicitly via
// FrameAllocatorDrainPools when the bitmap-accurate count matters
// (boot self-test, memory-pressure responses).
inline constexpr u32 kFramePoolDepth = 8;

struct FramePool
{
    u32 count;
    u32 _pad;
    PhysAddr frames[kFramePoolDepth];
};

constinit FramePool g_frame_pools[acpi::kMaxCpus] = {};
// Frame-pool hit counters — saturating per class BB (wrap → defense
// gap in long-running boots). Read by inspect / shell health command;
// never used for arithmetic that depends on modular wrap.
constinit util::SatU64 g_pool_alloc_hits = 0;
constinit util::SatU64 g_pool_free_hits = 0;

constexpr u64 kFrameRflagsIfBit = 1ULL << 9;

inline u64 FrameReadRflags()
{
    u64 f;
    asm volatile("pushfq; pop %0" : "=r"(f)::"memory");
    return f;
}

// IRQ-off scope guard for pool fast paths. Disabling interrupts on
// the running CPU pins us there (no migration mid-access) and keeps
// any IRQ handler that itself allocates frames from observing a
// half-updated pool.
struct FramePoolIrqOff
{
    u64 saved_rflags;
    FramePoolIrqOff() : saved_rflags(FrameReadRflags()) { arch::Cli(); }
    ~FramePoolIrqOff()
    {
        if ((saved_rflags & kFrameRflagsIfBit) != 0)
        {
            arch::Sti();
        }
    }
    FramePoolIrqOff(const FramePoolIrqOff&) = delete;
    FramePoolIrqOff& operator=(const FramePoolIrqOff&) = delete;
};

// Local alias keeps call sites tidy; delegates to the central core::Panic
// so the output format matches every other subsystem.
[[noreturn]] void PanicFrame(const char* message)
{
    core::Panic("mm/frame_allocator", message);
}

// ---------------------------------------------------------------------------
// Bitmap primitives.
// ---------------------------------------------------------------------------
inline void BitmapMarkUsed(u64 frame)
{
    if (frame >= g_bitmap_frames)
    {
        return; // out-of-range frames stay "used" by default; nothing to do.
    }
    u8& byte = g_bitmap[frame >> 3];
    const u8 mask = static_cast<u8>(1u << (frame & 7));
    if ((byte & mask) == 0)
    {
        byte = static_cast<u8>(byte | mask);
        --g_free_count;
        const u64 used = g_total_frames - g_free_count;
        if (used > g_peak_used_frames)
        {
            g_peak_used_frames = used;
        }
    }
}

inline void BitmapMarkFree(u64 frame)
{
    if (frame >= g_bitmap_frames)
    {
        return;
    }
    u8& byte = g_bitmap[frame >> 3];
    const u8 mask = static_cast<u8>(1u << (frame & 7));
    if ((byte & mask) != 0)
    {
        byte = static_cast<u8>(byte & ~mask);
        ++g_free_count;
    }
}

inline bool BitmapIsUsed(u64 frame)
{
    if (frame >= g_bitmap_frames)
    {
        return true;
    }
    return (g_bitmap[frame >> 3] & (1u << (frame & 7))) != 0;
}

// Overflow-free ceiling page count for any 64-bit physical address (gm:s27:01).
inline u64 FrameCountCeil(u64 bytes)
{
    return (bytes >> kPageSizeLog2) + (((bytes & (kPageSize - 1)) != 0) ? 1ULL : 0ULL);
}

inline void ReserveRange(u64 start_phys, u64 end_phys)
{
    if (end_phys <= start_phys || g_bitmap_frames == 0)
    {
        return;
    }
    const u64 first = start_phys >> kPageSizeLog2;
    if (first >= g_bitmap_frames)
    {
        return;
    }
    const u64 raw_last = FrameCountCeil(end_phys);
    const u64 last = (raw_last > g_bitmap_frames) ? g_bitmap_frames : raw_last;
    for (u64 f = first; f < last; ++f)
    {
        BitmapMarkUsed(f);
    }
}

// ---------------------------------------------------------------------------
// Multiboot2 tag iteration. The info structure is bootloader-controlled, so
// every cursor advance + mmap entry decode goes through the Rust walker in
// kernel/mm/multiboot2_rust/. This C++ shim turns the kernel-side
// `MultibootMmapEntry` callback contract into FFI calls.
// ---------------------------------------------------------------------------

// Upper bound on the byte slice the Rust walker is willing to
// trust. We don't know the bootloader's claimed `total_size`
// until we've parsed the header, so we pass an upper-bound here
// that's:
//   (a) larger than any plausible real info block (GRUB ships
//       ~1 KiB; we cap at 64 MiB inside the Rust crate too),
//   (b) reachable from `info_phys` via the kernel's identity
//       direct map (PagingInit maps the first 1 GiB physical →
//       higher-half, and the info struct always lives in low
//       memory because GRUB places it right after the kernel
//       image).
// The Rust parser cross-checks that the bootloader's claimed
// `total_size` doesn't exceed this bound AND doesn't exceed its
// own 64 MiB hard cap.
constexpr usize kMultibootProbeUpperBoundBytes = 64u * 1024u * 1024u;

template <typename Callback> void ForEachMmapEntry(uptr info_phys, Callback&& cb)
{
    using namespace ::duetos::mm::multiboot2_rust;
    const u8* info = reinterpret_cast<const u8*>(info_phys);

    DuetosMultibootInfoHeader hdr = {};
    if (!duetos_multiboot2_parse_header(info, kMultibootProbeUpperBoundBytes, &hdr))
    {
        return;
    }
    const usize info_len = static_cast<usize>(hdr.total_size);

    u32 cursor = static_cast<u32>(sizeof(MultibootInfoHeader));
    for (u32 hops = 0; hops < MULTIBOOT_TAG_HOP_CAP; ++hops)
    {
        DuetosMultibootTag tag = {};
        if (!duetos_multiboot2_next_tag(info, info_len, cursor, &tag))
        {
            break;
        }
        if (tag.tag_type == MULTIBOOT_TAG_END)
        {
            break;
        }

        if (tag.tag_type == MULTIBOOT_TAG_MMAP)
        {
            DuetosMultibootMmap mmap = {};
            if (duetos_multiboot2_parse_mmap(info, info_len, tag.offset, tag.size, &mmap))
            {
                u32 entry_off = mmap.entries_offset;
                const u32 entries_end = mmap.entries_offset + mmap.entries_byte_len;
                while (entry_off + mmap.entry_size <= entries_end)
                {
                    DuetosMultibootMmapEntry e = {};
                    if (!duetos_multiboot2_parse_mmap_entry(info, info_len, entry_off, &e))
                    {
                        break;
                    }
                    // Translate to the kernel-side C++ shape that
                    // the existing callbacks expect.
                    MultibootMmapEntry kernel_entry{};
                    kernel_entry.base_addr = e.base_addr;
                    kernel_entry.length = e.length;
                    kernel_entry.type = e.entry_type;
                    kernel_entry.reserved = e.reserved;
                    cb(kernel_entry);
                    entry_off += mmap.entry_size;
                }
            }
        }

        cursor = tag.next_offset;
        if (cursor >= info_len)
        {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Find the highest physical address the memory map describes. Used to size
// the bitmap. Reserved / bad RAM regions count — we need bits for them so
// their frames can be marked "used" persistently.
// ---------------------------------------------------------------------------
// Only consider regions we might allocate out of — reserved MMIO windows
// near the top of the physical address space (QEMU parks some at 1 TiB)
// should not force a multi-megabyte bitmap.
u64 ComputeHighestUsableAddr(uptr info_phys)
{
    // Cap tracked physical memory to the 52-bit architectural x86-64 limit so
    // corrupt high entries cannot wrap u64 arithmetic or size an unbounded
    // bitmap (gm:s27:01).
    constexpr u64 kMaxPhys52 = 1ULL << 52;
    u64 highest = 0;
    ForEachMmapEntry(info_phys,
                     [&](const MultibootMmapEntry& entry)
                     {
                         if (entry.type != kMmapTypeAvailable && entry.type != kMmapTypeAcpiReclaimable)
                         {
                             return;
                         }
                         if (entry.length == 0 || entry.length > (~0ULL - entry.base_addr))
                         {
                             return;
                         }
                         if (entry.base_addr >= kMaxPhys52)
                         {
                             return;
                         }
                         u64 top = entry.base_addr + entry.length;
                         if (top > kMaxPhys52)
                         {
                             top = kMaxPhys52;
                         }
                         if (top > highest)
                         {
                             highest = top;
                         }
                     });
    return highest;
}

// ---------------------------------------------------------------------------
// The slid UEFI embedded-blob range, as FrameAllocatorInit reserves it: the
// loader-supplied kernel_blob_phys_* when present, otherwise (a slid boot
// whose loader left them empty) the linked blob shifted by kaslr_slide. One
// definition so FindBitmapHome avoids exactly the range Init reserves.
// False (outputs untouched) when there is no slid blob range.
// ---------------------------------------------------------------------------
bool SlidBlobRange(const FrameAllocatorBootLayout* layout, u64* out_base, u64* out_end)
{
    if (layout == nullptr)
    {
        return false;
    }
    if (layout->kernel_blob_phys_end > layout->kernel_blob_phys_base)
    {
        *out_base = layout->kernel_blob_phys_base;
        *out_end = layout->kernel_blob_phys_end;
        return true;
    }
    const u64 linked_start = reinterpret_cast<u64>(_kernel_blob_start_phys);
    const u64 linked_end = reinterpret_cast<u64>(_kernel_blob_end_phys);
    if (layout->kaslr_slide != 0 && linked_end > linked_start)
    {
        *out_base = linked_start + layout->kaslr_slide;
        *out_end = linked_end + layout->kaslr_slide;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Find a "type == available" region large enough for the bitmap, above both
// the kernel image AND the Multiboot2 info struct, within the identity-
// mapped 1 GiB. Returns 0 on failure.
//
// GRUB places the info struct in low RAM just past the kernel — a naïve
// "above _kernel_end" search will pick an address that overwrites it.
// ---------------------------------------------------------------------------
u64 FindBitmapHome(uptr info_phys, u64 info_size, u64 bitmap_bytes, const FrameAllocatorBootLayout* layout)
{
    const u64 kernel_end_phys = reinterpret_cast<u64>(_kernel_end_phys);
    const u64 info_end_phys = info_phys + info_size;
    u64 floor = kernel_end_phys;
    // The installer kernel-ELF blob (DUETOS_INSTALLER_KERNEL_EMBED) sits right
    // after .bss, so in a build whose .bss already exceeds 32 MiB
    // (KASAN/UBSAN) `_kernel_end_phys` IS the blob start. A bitmap homed there
    // overwrote the blob's first pages and the installer then staged a corrupt
    // kernel image. Keep the bitmap above the blob on every boot path.
    const u64 blob_start_phys = reinterpret_cast<u64>(_kernel_blob_start_phys);
    const u64 blob_end_phys = reinterpret_cast<u64>(_kernel_blob_end_phys);
    if (blob_end_phys > blob_start_phys && blob_end_phys > floor)
    {
        floor = blob_end_phys;
    }
    if (layout == nullptr)
    {
        if (info_end_phys > floor)
        {
            floor = info_end_phys;
        }
    }
    else
    {
        // Keep the bitmap strictly above both the linked higher-half VA
        // override window (so PhysToVirt(home) is guaranteed 1:1) and the
        // slid kernel/blob physical ranges.
        if (layout->kernel_linked_end_phys > floor)
        {
            floor = layout->kernel_linked_end_phys;
        }
        if (layout->kernel_phys_end > floor)
        {
            floor = layout->kernel_phys_end;
        }
    }
    u64 slid_blob_base = 0;
    u64 slid_blob_end = 0;
    const bool have_slid_blob = SlidBlobRange(layout, &slid_blob_base, &slid_blob_end);
    if (have_slid_blob && slid_blob_end > floor)
    {
        floor = slid_blob_end;
    }
    const u64 identity_limit = 1ULL * 1024 * 1024 * 1024; // 1 GiB

    struct AvoidRange
    {
        u64 base;
        u64 end;
    };
    AvoidRange avoids[4] = {};
    u32 avoid_count = 0;
    avoids[avoid_count++] = {static_cast<u64>(info_phys), info_end_phys};
    if (layout != nullptr)
    {
        if (layout->uefi_reserved_end > layout->uefi_reserved_base)
        {
            avoids[avoid_count++] = {layout->uefi_reserved_base, layout->uefi_reserved_end};
        }
        if (layout->kernel_phys_end > layout->kernel_phys_base)
        {
            avoids[avoid_count++] = {layout->kernel_phys_base, layout->kernel_phys_end};
        }
    }
    if (have_slid_blob)
    {
        avoids[avoid_count++] = {slid_blob_base, slid_blob_end};
    }

    u64 chosen = 0;
    ForEachMmapEntry(info_phys,
                     [&](const MultibootMmapEntry& entry)
                     {
                         if (chosen != 0 || entry.type != kMmapTypeAvailable)
                         {
                             return;
                         }
                         if (entry.length == 0 || entry.length > (~0ULL - entry.base_addr))
                         {
                             return;
                         }

                         u64 start = entry.base_addr;
                         u64 end = entry.base_addr + entry.length;

                         // Clamp to identity-mapped range BEFORE rounding start
                         // up so high-base entries near UINT64_MAX cannot wrap
                         // `(start + kPageSize - 1)` back to 0 (gm:s27:01).
                         if (end > identity_limit)
                         {
                             end = identity_limit;
                         }
                         // Must start after the kernel image (and slid ranges on UEFI).
                         if (start < floor)
                         {
                             start = floor;
                         }
                         if (start >= end)
                         {
                             return;
                         }
                         // Align to page boundary (safe: start < end <= 1 GiB).
                         start = (start + kPageSize - 1) & ~(kPageSize - 1);

                         // Avoid overlapping mb_info, UEFI reserved page tables/boot_info,
                         // or slid kernel/blob ranges even when uefi_reserved sits high in RAM.
                         bool adjusted = true;
                         while (adjusted && end > start && end - start >= bitmap_bytes)
                         {
                             adjusted = false;
                             const u64 cand_end = start + bitmap_bytes;
                             for (u32 i = 0; i < avoid_count; ++i)
                             {
                                 if (avoids[i].end <= avoids[i].base)
                                 {
                                     continue;
                                 }
                                 if (start < avoids[i].end && cand_end > avoids[i].base)
                                 {
                                     if (avoids[i].end >= end)
                                     {
                                         start = end;
                                         break;
                                     }
                                     start = (avoids[i].end + kPageSize - 1) & ~(kPageSize - 1);
                                     adjusted = true;
                                     break;
                                 }
                             }
                         }

                         if (end > start && end - start >= bitmap_bytes)
                         {
                             chosen = start;
                         }
                     });
    return chosen;
}

void FreeAvailableMmapEntry(const MultibootMmapEntry& entry)
{
    if (entry.type != kMmapTypeAvailable || entry.length == 0)
    {
        return;
    }
    if (entry.length > (~0ULL - entry.base_addr))
    {
        return;
    }

    // Overflow-free page bounds clamped to the bitmap (gm:s27:01) and to the
    // allocation ceiling: a frame the allocator can never hand out stays
    // "used" in the bitmap, so it is never counted as free memory.
    const u64 first = FrameCountCeil(entry.base_addr);
    const u64 end = entry.base_addr + entry.length;
    u64 last = end >> kPageSizeLog2;
    const u64 limit = (g_alloc_ceiling_frames < g_bitmap_frames) ? g_alloc_ceiling_frames : g_bitmap_frames;
    if (last > limit)
    {
        last = limit;
    }
    for (u64 f = first; f < last; ++f)
    {
        BitmapMarkFree(f);
    }
}

// RAM frames the memory map describes below `limit_frames`. ACPI tables and
// NVS live in RAM, so they count; holes, MMIO and reserved ranges do not.
// Entries are rounded inwards exactly like FreeAvailableMmapEntry, and the sum
// is capped at the limit, so the result is never below the number of frames
// that function frees, even for a map whose entries overlap.
u64 CountRamFramesBelow(uptr info_phys, u64 limit_frames)
{
    u64 frames = 0;
    ForEachMmapEntry(info_phys,
                     [&](const MultibootMmapEntry& entry)
                     {
                         if (entry.type != kMmapTypeAvailable && entry.type != kMmapTypeAcpiReclaimable &&
                             entry.type != kMmapTypeAcpiNvs)
                         {
                             return;
                         }
                         if (entry.length == 0 || entry.length > (~0ULL - entry.base_addr))
                         {
                             return;
                         }
                         const u64 first = FrameCountCeil(entry.base_addr);
                         u64 last = (entry.base_addr + entry.length) >> kPageSizeLog2;
                         if (last > limit_frames)
                         {
                             last = limit_frames;
                         }
                         if (last > first)
                         {
                             frames += last - first;
                         }
                     });
    return (frames < limit_frames) ? frames : limit_frames;
}

} // namespace

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
void FrameAllocatorInit(uptr multiboot_info_phys)
{
    FrameAllocatorInit(multiboot_info_phys, nullptr);
}

void FrameAllocatorInit(uptr multiboot_info_phys, const FrameAllocatorBootLayout* layout)
{
    KLOG_TRACE_SCOPE("mm/frame", "FrameAllocatorInit");
    if (multiboot_info_phys == 0)
    {
        PanicFrame("null Multiboot2 info pointer");
    }

    // Summarise the memory map for boot diagnostics. This output is small
    // (typical QEMU runs produce <10 entries), readable on any serial
    // console, and the single fastest way to identify "the firmware handed
    // us something weird" bugs.
    SerialWrite("[mm] Multiboot2 memory map:\n");
    ForEachMmapEntry(multiboot_info_phys,
                     [&](const MultibootMmapEntry& entry)
                     {
                         SerialWrite("  base=");
                         SerialWriteHex(entry.base_addr);
                         SerialWrite(" len=");
                         SerialWriteHex(entry.length);
                         SerialWrite(" type=");
                         switch (entry.type)
                         {
                         case kMmapTypeAvailable:
                             SerialWrite("available");
                             break;
                         case kMmapTypeReserved:
                             SerialWrite("reserved");
                             break;
                         case kMmapTypeAcpiReclaimable:
                             SerialWrite("acpi-reclaimable");
                             break;
                         case kMmapTypeAcpiNvs:
                             SerialWrite("acpi-nvs");
                             break;
                         case kMmapTypeBadRam:
                             SerialWrite("bad-ram");
                             break;
                         default:
                             SerialWrite("unknown");
                             break;
                         }
                         SerialWrite("\n");
                     });

    const u64 highest = ComputeHighestUsableAddr(multiboot_info_phys);
    if (highest == 0)
    {
        PanicFrame("Multiboot2 info has no memory map");
    }

    g_bitmap_frames = FrameCountCeil(highest);
    g_bitmap_bytes = (g_bitmap_frames >> 3) + (((g_bitmap_frames & 7ULL) != 0) ? 1ULL : 0ULL);

    // Clamp the allocation ceiling to the direct map. A box with more
    // than 1 GiB of RAM (every non-trivial VirtualBox/VMware VM, real
    // hardware) would otherwise: fill the first GiB during boot, have
    // a scan pick the first free frame above it, then hard-panic in
    // PhysToVirt the instant the allocator tried to zero it. The
    // single-frame path already enforced this contract by *panicking*
    // (AllocateFrameAtIndex "frame past direct map, cannot zero"); we
    // now enforce it by *not scanning there*, so the over-1-GiB case
    // degrades to a clean kNullFrame the existing callers already
    // handle instead of taking down the box.
    constexpr u64 kDirectMapFrames = kDirectMapBytes >> kPageSizeLog2;
    g_alloc_ceiling_frames = (g_bitmap_frames < kDirectMapFrames) ? g_bitmap_frames : kDirectMapFrames;

    const auto* info = reinterpret_cast<const MultibootInfoHeader*>(multiboot_info_phys);
    const u64 info_size = info->total_size;

    // Copy the multiboot info into kernel BSS so post-MmFinalizePaging
    // consumers (acpi::AcpiInit, in particular) see a stable, kernel-
    // owned snapshot. The line-557 ReserveRange below pins the original
    // physical page, but per the 2026-05-24 VBox boot capture
    // (OneDrive Desktop\\DuetOS Logs\\serial.txt, e792bd2f → 9bc0c84e),
    // total_size read via PhysToVirt later returns 0x80cc79b0 — i.e.
    // the page content is no longer the multiboot info. ReserveRange
    // only marks the bitmap; nothing in the kernel actually re-reads
    // the bitmap before allocating, so an init-path direct-write or
    // a low-1-MiB BIOS scribble can clobber the page despite the
    // reservation. Mirror FindBootCmdline's cached-cmdline pattern:
    // snapshot once while the data is fresh, serve every later caller
    // from the kernel-owned copy. Cap at 8 KiB — GRUB ships ~1 KiB and
    // every multiboot2 loader we've surveyed stays well under 4 KiB.
    if (info_size > 0 && info_size <= sizeof(g_multiboot_info_snapshot))
    {
        const auto* src = reinterpret_cast<const u8*>(multiboot_info_phys);
        for (u64 i = 0; i < info_size; ++i)
        {
            g_multiboot_info_snapshot[i] = src[i];
        }
        g_multiboot_info_snapshot_size = info_size;
    }
    else
    {
        SerialWrite("[mm] multiboot info too large for snapshot; size=");
        SerialWriteHex(info_size);
        SerialWrite("\n");
    }

    const u64 home = FindBitmapHome(multiboot_info_phys, info_size, g_bitmap_bytes, layout);
    if (home == 0)
    {
        PanicFrame("no available region large enough for the bitmap");
    }

    // Store the bitmap as a KERNEL-HALF VA, not the raw phys address.
    // Reason: at boot the kernel runs on the boot PML4 which identity-
    // maps the first 1 GiB, so `home` (a low phys addr) is a valid VA
    // there. But per-process ASes (AddressSpaceCreate) zero PML4[0];
    // the identity map disappears, and any kernel code running on a
    // task's AS that dereferences g_bitmap would #PF. Routing through
    // PhysToVirt puts the pointer in PML4[511] (the direct map) which
    // IS copied into every AS, so AllocateFrame remains reachable from
    // syscall context no matter which task is on-CPU. Triggered by
    // the Linux sys_mmap path, which is the first kernel consumer to
    // call AllocateFrame on an active user AS.
    g_bitmap = static_cast<u8*>(PhysToVirt(home));

    // Default every bit to "used". Only explicit "available" regions flip
    // back to "free" below — anything the bootloader didn't describe stays
    // reserved by construction.
    for (u64 i = 0; i < g_bitmap_bytes; ++i)
    {
        g_bitmap[i] = 0xFF;
    }
    // Not g_bitmap_frames: that is an address bound and spans the PCI hole.
    g_total_frames = CountRamFramesBelow(multiboot_info_phys, g_alloc_ceiling_frames);
    g_installed_frames = CountRamFramesBelow(multiboot_info_phys, g_bitmap_frames);
    g_free_count = 0;

    ForEachMmapEntry(multiboot_info_phys, [&](const MultibootMmapEntry& entry) { FreeAvailableMmapEntry(entry); });

    // RAM the firmware keeps (ACPI tables and NVS).
    u64 hw_reserved = (g_total_frames > g_free_count) ? (g_total_frames - g_free_count) : 0ULL;
    u64 kernel_image = 0ULL;
    auto charge_delta = [](u64 free_before, u64* bucket)
    {
        if (free_before > g_free_count)
        {
            *bucket += (free_before - g_free_count);
        }
    };

    // Low 1 MiB hosts BIOS structures, video memory, and real-mode IVT.
    // Even if Multiboot2 claimed it's "available", we never allocate from
    // there — too much legacy hardware still pokes around down here.
    {
        const u64 fb = g_free_count;
        ReserveRange(0, 0x100000);
        charge_delta(fb, &hw_reserved);
    }

    // Kernel image (and, on slid UEFI boots, the full linked VA override
    // window so PhysToVirt(frame) can never alias the slid kernel image).
    u64 linked_kernel_end = reinterpret_cast<u64>(_kernel_end_phys);
    if (layout != nullptr && layout->kernel_linked_end_phys > linked_kernel_end)
    {
        linked_kernel_end = layout->kernel_linked_end_phys;
    }
    g_linked_override_end_phys = linked_kernel_end;
    {
        const u64 fb = g_free_count;
        ReserveRange(reinterpret_cast<u64>(_kernel_start_phys), linked_kernel_end);
        charge_delta(fb, &kernel_image);
    }

    // Installer kernel-ELF embed blob. linker.ld floats .kernel_elf_blob at
    // max(32 MiB, post-.bss) inside the 1 GiB direct map so it stays disjoint
    // from [_kernel_start_phys, _kernel_end_phys); reserve its actual extent
    // so the allocator never hands those frames out. Zero-length when
    // DUETOS_INSTALLER_KERNEL_EMBED is OFF → no-op.
    {
        const u64 fb = g_free_count;
        ReserveRange(reinterpret_cast<u64>(_kernel_blob_start_phys), reinterpret_cast<u64>(_kernel_blob_end_phys));
        charge_delta(fb, &kernel_image);
    }

    // Direct UEFI handoff physical ranges: slid kernel image, slid embedded
    // blob (if any), and UEFI loader persistent page-table / boot-info region.
    g_slid_kernel_start_phys = 0;
    g_slid_kernel_end_phys = 0;
    g_slid_blob_start_phys = 0;
    g_slid_blob_end_phys = 0;
    g_uefi_reserved_start_phys = 0;
    g_uefi_reserved_end_phys = 0;
    if (layout != nullptr)
    {
        if (layout->kernel_phys_end > layout->kernel_phys_base)
        {
            g_slid_kernel_start_phys = layout->kernel_phys_base;
            g_slid_kernel_end_phys = layout->kernel_phys_end;
            const u64 fb = g_free_count;
            ReserveRange(layout->kernel_phys_base, layout->kernel_phys_end);
            charge_delta(fb, &kernel_image);
        }
        u64 slid_blob_base = 0;
        u64 slid_blob_end = 0;
        if (SlidBlobRange(layout, &slid_blob_base, &slid_blob_end))
        {
            g_slid_blob_start_phys = slid_blob_base;
            g_slid_blob_end_phys = slid_blob_end;
            const u64 fb = g_free_count;
            ReserveRange(slid_blob_base, slid_blob_end);
            charge_delta(fb, &kernel_image);
        }
        if (layout->uefi_reserved_end > layout->uefi_reserved_base)
        {
            g_uefi_reserved_start_phys = layout->uefi_reserved_base;
            g_uefi_reserved_end_phys = layout->uefi_reserved_end;
            const u64 fb = g_free_count;
            ReserveRange(layout->uefi_reserved_base, layout->uefi_reserved_end);
            charge_delta(fb, &hw_reserved);
        }
    }

    // The bitmap itself, multiboot info, xAPIC windows, AP trampoline, and frame 0.
    {
        const u64 fb = g_free_count;
        ReserveRange(home, home + g_bitmap_bytes);

        // Multiboot2 info structure — we still need to read it past Init, and
        // downstream code may parse more tags. Pin its whole page range. Use
        // info_size captured before any bitmap writes: FindBitmapHome already
        // placed the bitmap past this range, so it's safe — but keeping the
        // captured value is defensive.
        ReserveRange(multiboot_info_phys, multiboot_info_phys + info_size);

        // Firmware MMIO windows. On a well-behaved BIOS / UEFI these are
        // already marked "reserved" in the Multiboot2 mmap (so the
        // "available" pass above never flipped their bits free in the
        // first place). On a real-hardware box where firmware lied and
        // reported these as available — or where the mmap simply stops
        // below 0xFEE00000 and our `highest` extended the bitmap past it
        // (any machine with > 4 GiB RAM crosses this threshold) — the
        // bitmap would happily hand the LAPIC's MMIO page to a kernel
        // allocator, and the next LapicWrite would scribble onto random
        // kheap memory. Belt-and-braces: reserve the canonical xAPIC
        // windows at every boot.
        //
        //   0xFEC00000  IOAPIC base (one 4 KiB window; multi-IOAPIC
        //               firmware may use additional pages — covered by
        //               the BIOS' "reserved" mmap entry for the wider
        //               range).
        //   0xFED00000  HPET base (one 4 KiB window).
        //   0xFEE00000  LAPIC base (one 4 KiB window).
        //
        // The actual LAPIC base is read from IA32_APIC_BASE later, so a
        // relocated LAPIC won't be covered here — but the default
        // address is what 99%+ of real hardware uses, and the firmware
        // mmap should cover any relocated case.
        ReserveRange(0xFEC00000ull, 0xFEC00000ull + 0x1000);
        ReserveRange(0xFED00000ull, 0xFED00000ull + 0x1000);
        ReserveRange(0xFEE00000ull, 0xFEE00000ull + 0x1000);

        // SMP AP trampoline frame at 0x8000 — used by ap_trampoline.S
        // when the BSP brings APs up via INIT/SIPI/SIPI. It's already
        // covered by the broad 0..1MiB reserve above, but a future
        // change that tightens the low reserve (e.g. for ISA DMA
        // bounce buffers) would silently re-enable allocation from
        // 0x8000 and corrupt the in-flight AP image during bring-up.
        // Mark it explicitly so the dependency is greppable.
        BitmapMarkUsed(0x8000 >> kPageSizeLog2);

        // Frame 0 is never handed out — it aliases kNullFrame, used as the
        // "no memory" sentinel. Defense in depth over the 1 MiB reserve above.
        BitmapMarkUsed(0);
        charge_delta(fb, &hw_reserved);
    }

    g_hw_reserved_frames = hw_reserved;
    g_kernel_image_frames = kernel_image;
    g_peak_used_frames = g_total_frames - g_free_count;
    g_next_hint = 0;
}

// Inner search shared by `AllocateFrame` and `AllocateFrameInRange`.
// `max_frames` clamps the highest frame index considered (exclusive).
// Returns the bitmap index on success or `g_bitmap_frames` (a
// sentinel one past the end) on failure.
namespace
{

// Walk [lo, hi) byte-wise looking for any 0 bit. Returns the frame
// index of the first free bit found, or g_bitmap_frames on miss.
// Whole-byte stride lets a fully-used 8-frame region be rejected
// in a single load + compare instead of 8 bit tests, which is the
// dominant cost on a large mostly-used bitmap.
u64 BitmapFindFreeLinear(u64 lo, u64 hi)
{
    if (lo >= hi)
        return g_bitmap_frames;
    // Handle the (possibly partial) first byte explicitly so the
    // bulk loop below can assume byte-aligned input.
    u64 byte_idx = lo >> 3;
    const u32 head_bit = static_cast<u32>(lo & 7u);
    if (head_bit != 0)
    {
        u8 byte = g_bitmap[byte_idx];
        // Mask off bits below lo so we don't return a stale free
        // bit that came before our search window.
        const u8 head_mask = static_cast<u8>((1u << head_bit) - 1u);
        const u8 cand = static_cast<u8>((~byte) & static_cast<u8>(~head_mask));
        if (cand != 0)
        {
            const u32 bit = static_cast<u32>(__builtin_ctz(cand));
            const u64 frame = (byte_idx << 3) + bit;
            if (frame < hi)
                return frame;
            return g_bitmap_frames;
        }
        ++byte_idx;
    }
    // Bulk: byte at a time. Stop at the byte containing hi-1.
    const u64 end_byte = hi >> 3; // exclusive upper for full-byte loop
    while (byte_idx < end_byte)
    {
        const u8 byte = g_bitmap[byte_idx];
        if (byte != 0xFFu)
        {
            const u32 bit = static_cast<u32>(__builtin_ctz(static_cast<u8>(~byte)));
            return (byte_idx << 3) + bit;
        }
        ++byte_idx;
    }
    // Final (possibly partial) tail byte if hi is not byte-aligned.
    const u32 tail_bit = static_cast<u32>(hi & 7u);
    if (tail_bit != 0)
    {
        const u8 byte = g_bitmap[byte_idx];
        const u8 tail_mask = static_cast<u8>((1u << tail_bit) - 1u);
        const u8 cand = static_cast<u8>((~byte) & tail_mask);
        if (cand != 0)
        {
            const u32 bit = static_cast<u32>(__builtin_ctz(cand));
            return (byte_idx << 3) + bit;
        }
    }
    return g_bitmap_frames;
}

u64 BitmapFindFreeBelow(u64 max_frames)
{
    if (max_frames > g_alloc_ceiling_frames)
        max_frames = g_alloc_ceiling_frames;
    if (max_frames == 0)
        return g_bitmap_frames;
    const u64 start = (g_next_hint < max_frames) ? g_next_hint : 0;
    // Linearize the wrap: scan [start, max_frames) first, then
    // [0, start). Each half drives the byte-stride scan helper.
    const u64 first = BitmapFindFreeLinear(start, max_frames);
    if (first < g_bitmap_frames)
        return first;
    if (start > 0)
    {
        const u64 second = BitmapFindFreeLinear(0, start);
        if (second < g_bitmap_frames)
            return second;
    }
    return g_bitmap_frames;
}

// Search a [lo, hi) bitmap subrange starting at `hint` and wrapping
// inside the subrange. Returns g_bitmap_frames on miss. Used by the
// NUMA-biased path so the calling CPU's local node gets first dibs.
u64 BitmapFindFreeInRange(u64 lo, u64 hi, u64 hint)
{
    if (lo >= g_alloc_ceiling_frames)
        return g_bitmap_frames;
    if (hi > g_alloc_ceiling_frames)
        hi = g_alloc_ceiling_frames;
    if (hi <= lo)
        return g_bitmap_frames;
    if (hint < lo || hint >= hi)
        hint = lo;
    // Linearize the wrap and let the byte-stride scanner do both
    // halves; identical structure to BitmapFindFreeBelow above.
    const u64 first = BitmapFindFreeLinear(hint, hi);
    if (first < g_bitmap_frames)
        return first;
    if (hint > lo)
    {
        const u64 second = BitmapFindFreeLinear(lo, hint);
        if (second < g_bitmap_frames)
            return second;
    }
    return g_bitmap_frames;
}

// Map an APIC-derived NUMA node index to the [start, end) bitmap
// span recorded for it. Returns false when the node has no recorded
// memory-affinity range (degrades to the global path).
bool NumaNodeRange(u8 node, u64* lo, u64* hi, u64* hint)
{
    if (g_numa_node_count == 0 || node >= acpi::srat::kMaxNumaNodes)
        return false;
    const u64 start = g_node_start_frame[node];
    const u64 end = g_node_end_frame[node];
    if (end <= start)
        return false;
    if (lo)
        *lo = start;
    if (hi)
        *hi = end;
    if (hint)
        *hint = g_node_hint[node];
    return true;
}

// Look up the calling CPU's NUMA node. Returns kTopologyUnknownNode
// when the topology table isn't ready, the SRAT didn't register a
// node for this APIC, or the BSP path predates `TopologyInitBsp`.
// Cheap: one PerCpu fetch + one indexed read.
u8 CurrentCpuNumaNode()
{
    using ::duetos::cpu::CurrentCpuIdOrBsp;
    using ::duetos::cpu::kTopologyUnknownNode;
    using ::duetos::cpu::TopologyForCpu;
    const u32 cpu_id = CurrentCpuIdOrBsp();
    const auto* row = TopologyForCpu(cpu_id);
    if (row == nullptr)
        return kTopologyUnknownNode;
    return row->numa_node;
}

PhysAddr AllocateFrameAtIndex(u64 frame)
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    BitmapMarkUsed(frame);
    g_next_hint = frame + 1;
    const PhysAddr phys = frame << kPageSizeLog2;
    // Same direct-map zero policy as AllocateFrame — we cannot zero
    // a frame past the direct map without spilling into MapMmio,
    // and handing back un-zeroed memory is an info-leak primitive.
    if (phys >= kDirectMapBytes)
        PanicFrame("AllocateFrameAtIndex: frame past direct map, cannot zero");
    auto* virt = static_cast<u8*>(PhysToVirt(phys));
    for (u64 b = 0; b < kPageSize; ++b)
        virt[b] = 0;
    return phys;
}

} // namespace

void FrameAllocatorNumaSelfTest()
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    arch::SerialWrite("[mm/frame] numa self-test\n");

    // Path 1 — UMA fallback. AllocateFrameNode with a sentinel node
    // (or with the node table empty) routes through the global
    // linear-scan path. Always covered: even on a NUMA boot, a node
    // index past the recorded count is treated as "no range" and
    // falls through.
    const PhysAddr fallback = AllocateFrameNode(acpi::srat::kNoNode).value_or(kNullFrame);
    if (fallback == kNullFrame)
    {
        core::Panic("mm/frame", "numa self-test: UMA fallback alloc failed");
    }
    FreeFrame(fallback);

    // Path 2 — node-biased. Only meaningful when SRAT registered
    // a memory-affinity record; otherwise the test degrades to the
    // same global-path coverage above. SKIP cleanly so QEMU boots
    // without an SRAT see [SKIP] not panic.
    if (g_numa_node_count == 0)
    {
        arch::SerialWrite("[mm/frame] numa self-test SKIP (no SRAT memory records — UMA boot)\n");
        return;
    }

    // Find the first node with a non-empty range.
    u8 test_node = acpi::srat::kNoNode;
    for (u8 i = 0; i < g_numa_node_count; ++i)
    {
        if (g_node_end_frame[i] > g_node_start_frame[i])
        {
            test_node = i;
            break;
        }
    }
    if (test_node == acpi::srat::kNoNode)
    {
        arch::SerialWrite("[mm/frame] numa self-test SKIP (every node range collapsed to empty)\n");
        return;
    }
    const PhysAddr local = AllocateFrameNode(test_node).value_or(kNullFrame);
    if (local == kNullFrame)
    {
        core::Panic("mm/frame", "numa self-test: AllocateFrameNode(local) failed");
    }
    const u64 local_frame = local >> kPageSizeLog2;
    if (local_frame < g_node_start_frame[test_node] || local_frame >= g_node_end_frame[test_node])
    {
        // Allowed: the local node was full at boot and the path
        // fell through to the global pool. Log the surprise but
        // don't panic — it's correct behaviour.
        arch::SerialWrite("[mm/frame] numa self-test: node-local exhausted, fell back to global (frame ");
        arch::SerialWriteHex(local_frame);
        arch::SerialWrite(")\n");
    }
    else
    {
        arch::SerialWrite("[mm/frame] numa self-test OK (node-local frame=");
        arch::SerialWriteHex(local_frame);
        arch::SerialWrite(")\n");
    }
    FreeFrame(local);
}

void FrameAllocatorBuildNumaRanges()
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    KLOG_TRACE_SCOPE("mm/frame", "FrameAllocatorBuildNumaRanges");
    // Reset the per-node table. Idempotent across re-init paths
    // (the slab self-test re-runs SRAT parsing).
    for (u8 i = 0; i < acpi::srat::kMaxNumaNodes; ++i)
    {
        g_node_start_frame[i] = 0;
        g_node_end_frame[i] = 0;
        g_node_hint[i] = 0;
    }
    g_numa_node_count = 0;

    const u8 mem_count = acpi::srat::SratMemoryRangeCount();
    if (mem_count == 0)
    {
        // UMA boot — no SRAT memory-affinity records. AllocateFrame
        // takes the global linear-scan path verbatim.
        KLOG_INFO("mm/frame", "NUMA: no SRAT memory ranges, UMA path active");
        return;
    }

    // Walk every memory-affinity record and update the per-node
    // span union. Multi-range nodes (rare — usually a single 0..N
    // range per node) get the union span.
    for (u8 i = 0; i < mem_count; ++i)
    {
        acpi::srat::MemoryRange r{};
        if (!acpi::srat::SratMemoryRange(i, &r))
            continue;
        if (!r.enabled || r.length == 0 || r.length > (~0ULL - r.base))
            continue;
        if (r.node >= acpi::srat::kMaxNumaNodes)
            continue;
        const u64 lo = r.base >> kPageSizeLog2;
        const u64 hi = FrameCountCeil(r.base + r.length);
        if (hi <= lo)
            continue;
        u64& cur_lo = g_node_start_frame[r.node];
        u64& cur_hi = g_node_end_frame[r.node];
        if (cur_hi == 0)
        {
            cur_lo = lo;
            cur_hi = hi;
            g_node_hint[r.node] = lo;
        }
        else
        {
            if (lo < cur_lo)
                cur_lo = lo;
            if (hi > cur_hi)
                cur_hi = hi;
        }
        if (r.node + 1 > g_numa_node_count)
            g_numa_node_count = static_cast<u8>(r.node + 1);
    }

    // Clip every node's span to the bitmap. Some firmware reports
    // memory-affinity records covering MMIO holes or memory above
    // the physical pool we're tracking; clipping keeps the bitmap
    // index in-bounds.
    for (u8 i = 0; i < g_numa_node_count; ++i)
    {
        if (g_node_end_frame[i] > g_bitmap_frames)
            g_node_end_frame[i] = g_bitmap_frames;
        if (g_node_start_frame[i] >= g_bitmap_frames)
        {
            g_node_start_frame[i] = 0;
            g_node_end_frame[i] = 0;
        }
        if (g_node_hint[i] < g_node_start_frame[i] || g_node_hint[i] >= g_node_end_frame[i])
            g_node_hint[i] = g_node_start_frame[i];
    }

    arch::SerialWrite("[mm/frame] NUMA ranges: nodes=");
    arch::SerialWriteHex(g_numa_node_count);
    arch::SerialWrite("\n");
    for (u8 i = 0; i < g_numa_node_count; ++i)
    {
        if (g_node_end_frame[i] == 0)
            continue;
        arch::SerialWrite("[mm/frame]   node ");
        arch::SerialWriteHex(i);
        arch::SerialWrite(": frames [");
        arch::SerialWriteHex(g_node_start_frame[i]);
        arch::SerialWrite(", ");
        arch::SerialWriteHex(g_node_end_frame[i]);
        arch::SerialWrite(") = ");
        arch::SerialWriteHex(g_node_end_frame[i] - g_node_start_frame[i]);
        arch::SerialWrite(" frames\n");
    }
}

static core::Result<PhysAddr> AllocateFrameInRangeUnaccounted(PhysAddr max_phys)
{
    // Caller (the public wrapper below) holds g_frame_lock.
    u64 max_frames = g_bitmap_frames;
    if (max_phys != 0)
    {
        // Round DOWN to a frame index — the constraint is "physical
        // address strictly less than max_phys".
        max_frames = max_phys >> kPageSizeLog2;
    }
    const u64 frame = BitmapFindFreeBelow(max_frames);
    if (frame >= g_bitmap_frames)
    {
        KLOG_ONCE_WARN("mm/frame", "AllocateFrameInRange: no free frame in range");
        return core::Err{core::ErrorCode::OutOfMemory};
    }
    return AllocateFrameAtIndex(frame);
}

namespace
{

// Finalise a successful frame pick — common tail shared by the
// global linear scan and the NUMA-biased path. Performs the kernel-
// PT registry guard, marks the bitmap, advances hints, zeros the
// page, and returns its physical address. `node` is the dense
// NUMA index when the frame came out of a NUMA-biased path
// (so g_node_hint[node] gets its round-robin update), or
// `acpi::srat::kNoNode` for the global path (only g_next_hint
// advances).
PhysAddr ProcessAndReturnFrame(u64 frame, u8 node)
{
    const PhysAddr phys = frame << kPageSizeLog2;
    if (FrameAllocatorIsRegisteredKernelPt(phys))
    {
        core::PanicWithValue("mm/frame_allocator",
                             "AllocateFrame returning a registered kernel-PT frame (stale free upstream)", phys);
    }
    BitmapMarkUsed(frame);
    g_next_hint = frame + 1;
    if (node != acpi::srat::kNoNode && node < acpi::srat::kMaxNumaNodes)
    {
        g_node_hint[node] = frame + 1;
    }
    if (phys >= kDirectMapBytes)
    {
        PanicFrame("AllocateFrame: frame past direct map, cannot zero");
    }
    auto* virt = static_cast<u8*>(PhysToVirt(phys));
    for (u64 b = 0; b < kPageSize; ++b)
    {
        virt[b] = 0;
    }
    return phys;
}

} // namespace

static core::Result<PhysAddr> AllocateFrameNodeUnaccounted(u8 node)
{
    // Caller (the public wrapper below, or AllocateFrameUnaccounted) holds g_frame_lock.
    if (OomInjectionAppliesHere())
    {
        if (g_fail_after == 1)
        {
            g_fail_after = 0;
            g_fail_after_task = nullptr;
            return core::Err{core::ErrorCode::OutOfMemory};
        }
        --g_fail_after;
    }
    u64 lo = 0;
    u64 hi = 0;
    u64 hint = 0;
    if (NumaNodeRange(node, &lo, &hi, &hint))
    {
        const u64 frame = BitmapFindFreeInRange(lo, hi, hint);
        if (frame < g_bitmap_frames)
        {
            return ProcessAndReturnFrame(frame, node);
        }
        // Local node exhausted — fall through to the global path.
        // Same-node OOM is rare on a healthy NUMA box; when it
        // happens we'd rather have a remote frame than fail the
        // allocation.
    }
    // Global linear scan (UMA fallback). Identical semantics to the
    // pre-NUMA AllocateFrame loop.
    for (u64 i = 0; i < g_alloc_ceiling_frames; ++i)
    {
        u64 frame = g_next_hint + i;
        if (frame >= g_alloc_ceiling_frames)
            frame -= g_alloc_ceiling_frames;
        if (!BitmapIsUsed(frame))
        {
            return ProcessAndReturnFrame(frame, /*node=*/acpi::srat::kNoNode);
        }
    }
    KLOG_ONCE_WARN("mm/frame", "out of physical frames (AllocateFrameNode)");
    KLOG_CRITICAL_A(::duetos::core::LogArea::Memory, "mm/frame", "AllocateFrameNode: physical OOM");
    KDBG(Mm, "mm/frame", "AllocateFrameNode OOM");
    KBP_PROBE(::duetos::debug::ProbeId::kPhysAllocFail);
    // Journal the OOM as a SoftFaultRecov: the caller's null-handling
    // is the workaround that's now load-bearing. Pin = "mm/frame-alloc"
    // so dedup groups every physical OOM under a single record (the
    // journal must not amplify pressure under sustained allocation
    // failures). ctx_a is the frames-free-at-fail count so the off-line
    // tooling can see whether the request was just outsized vs. the
    // bitmap was actually exhausted.
    // Capture the UPSTREAM caller (one frame up) so the offline
    // OOM nullcheck patch generator has the actual allocation
    // site to insert a check after, not the address inside this
    // function.
    const auto upstream = reinterpret_cast<u64>(__builtin_return_address(0));
    (void)::duetos::diag::FixJournalRecordAtCaller(
        ::duetos::diag::FixDetector::SoftFaultRecov, "mm/frame-alloc",
        "physical OOM: AllocateFrameNode returned kNullFrame; investigate caller's null-handling and frame budget",
        FreeFramesCount(), /*ctx_b=*/0, /*severity=*/2, upstream);
    return core::Err{core::ErrorCode::OutOfMemory};
}

static core::Result<PhysAddr> AllocateFrameUnaccounted()
{
    // Caller (the public wrapper below) holds g_frame_lock.
    // ---- Per-CPU warm pool fast path ------------------------------
    // Skip when OOM injection is active so the test counter still
    // drives the failing leg the slow path is meant to exercise.
    if (!OomInjectionAppliesHere())
    {
        PhysAddr from_pool = kNullFrame;
        {
            FramePoolIrqOff guard;
            const u32 cpu = cpu::CurrentCpuIdOrBsp();
            if (cpu < acpi::kMaxCpus)
            {
                FramePool& p = g_frame_pools[cpu];
                if (p.count > 0)
                {
                    from_pool = p.frames[--p.count];
                    ++g_pool_alloc_hits;
                }
            }
        }
        if (from_pool != kNullFrame)
        {
            // Frame is bitmap=USED already (it came from FreeFrame's
            // pool push, which keeps the bitmap bit set). Zero before
            // returning to satisfy the same info-leak invariant as
            // the slow path: any prior content (including the 0xDE
            // poison stamped on free) is wiped before a new caller
            // can read it.
            if (from_pool >= kDirectMapBytes)
            {
                PanicFrame("AllocateFrame: pool frame past direct map, cannot zero");
            }
            auto* virt = static_cast<u8*>(PhysToVirt(from_pool));
            for (u64 b = 0; b < kPageSize; ++b)
            {
                virt[b] = 0;
            }
            return from_pool;
        }
    }

    // Hot path with NUMA bias. When SRAT memory-affinity records
    // were registered, route through `AllocateFrameNode` with the
    // current CPU's local node (for free on UMA — kNoNode falls
    // straight through to the global scan). The OOM-injection
    // counter is consumed inside `AllocateFrameNode` so the
    // per-test scaffolding still drives the same OOM ladder.
    if (g_numa_node_count > 0)
    {
        return AllocateFrameNodeUnaccounted(CurrentCpuNumaNode());
    }

    // UMA / pre-NUMA path — identical behaviour to the original
    // hot loop. Kept verbatim so SRAT-less boots see no regression.
    if (OomInjectionAppliesHere())
    {
        if (g_fail_after == 1)
        {
            g_fail_after = 0;
            g_fail_after_task = nullptr;
            return core::Err{core::ErrorCode::OutOfMemory};
        }
        --g_fail_after;
    }
    for (u64 i = 0; i < g_alloc_ceiling_frames; ++i)
    {
        const u64 frame = g_next_hint + i;
        if (frame >= g_alloc_ceiling_frames)
        {
            // Wrap the hint and try from 0.
            g_next_hint = 0;
            return AllocateFrameUnaccounted();
        }

        if (!BitmapIsUsed(frame))
        {
            const PhysAddr phys = frame << kPageSizeLog2;
            // Symmetric check to FreeFrame's PT-registry guard:
            // if AllocateFrame is about to return a frame that's
            // currently registered as a live kernel page table,
            // SOMEONE freed it earlier without unregistering. Panic
            // with the offending physical address so the bad caller
            // surfaces in the boot log instead of the kernel
            // silently triple-faulting later when the new owner
            // overwrites the PT.
            if (FrameAllocatorIsRegisteredKernelPt(phys))
            {
                core::PanicWithValue("mm/frame_allocator",
                                     "AllocateFrame returning a registered kernel-PT frame (stale free upstream)",
                                     phys);
            }
            BitmapMarkUsed(frame);
            g_next_hint = frame + 1;
            // Zero the frame before handing it out. Prevents any
            // stale content (a reaper'd task struct, freed kheap
            // chunk, previous user process's page) from leaking
            // into the new owner. Hardens against info-leak
            // primitives in future user-visible allocation paths
            // (SYS_MMAP etc.): a malicious process that allocates
            // a fresh page and reads it sees only zeros.
            //
            // Only frames inside the 1 GiB direct map are
            // reachable for zeroing today. A frame above the
            // direct-map window has no virtual alias we can
            // safely touch without spilling the allocator into
            // MapMmio during bring-up. Until a dynamic-direct-map
            // or MapMmio-based zeroing helper lands, halt loud
            // rather than quietly hand out un-zeroed memory —
            // that would be an info-leak primitive as soon as a
            // user-visible allocator (SYS_MMAP, page-cache) gets
            // a consumer with >1 GiB of RAM. Bitmap initialisation
            // already reserves memory past the direct-map window
            // as used, so this branch should be unreachable today;
            // the panic is defence-in-depth against a future
            // caller accidentally freeing or coloring a high
            // frame back into the pool.
            //
            // Cost: 4 KiB memset per allocation. Boot does hundreds
            // of these (~ms total). If this ever shows up in a
            // profile, a GFP_ZERO / GFP_NOZERO split is the fix.
            if (phys >= kDirectMapBytes)
            {
                PanicFrame("AllocateFrame: frame past direct map, cannot zero");
            }
            auto* virt = static_cast<u8*>(PhysToVirt(phys));
            for (u64 b = 0; b < kPageSize; ++b)
            {
                virt[b] = 0;
            }
            return phys;
        }
    }
    // Physical memory exhausted. Warn once per boot — repeat spam
    // during a sustained OOM storm helps nobody. Callers get the
    // kNullFrame return value to react to. Critical-level too:
    // an OOM is a degraded-but-running event and should pop above
    // any per-area Warn-and-below filters operators set.
    KLOG_ONCE_WARN("mm/frame", "out of physical frames (AllocateFrame)");
    KLOG_CRITICAL_A(::duetos::core::LogArea::Memory, "mm/frame", "AllocateFrame: physical OOM");
    KDBG(Mm, "mm/frame", "AllocateFrame OOM");
    KBP_PROBE(::duetos::debug::ProbeId::kPhysAllocFail);
    return core::Err{core::ErrorCode::OutOfMemory};
}

static void FreeFrameUnaccounted(PhysAddr frame)
{
    // Caller (the public wrapper below) holds g_frame_lock.
    if (frame == kNullFrame)
    {
        return; // Freeing a null pointer is a no-op, matches convention.
    }
    // A non-page-aligned frame address means the caller computed it
    // wrong — masking the low bits would silently free an unrelated
    // adjacent frame. Halt loudly so the corruption stops here.
    if ((frame & (kPageSize - 1)) != 0)
    {
        core::PanicWithValue("mm/frame_allocator", "FreeFrame called with non-page-aligned address", frame);
    }
    // Guard against any caller freeing a frame that backs the kernel
    // image (.text / .rodata / .data / .bss / boot tables). Those
    // frames are reserved at FrameAllocatorInit and never legitimately
    // handed out, so a FreeFrame call inside that range is always a
    // caller bug.
    const u64 kimg_start = reinterpret_cast<u64>(_kernel_start_phys);
    const u64 kimg_end = g_linked_override_end_phys > reinterpret_cast<u64>(_kernel_end_phys)
                             ? g_linked_override_end_phys
                             : reinterpret_cast<u64>(_kernel_end_phys);
    if (frame >= kimg_start && frame < kimg_end)
    {
        core::PanicWithValue("mm/frame_allocator", "FreeFrame attempts to free a kernel-image frame (bug in caller)",
                             frame);
    }
    if (g_slid_kernel_end_phys > g_slid_kernel_start_phys && frame >= g_slid_kernel_start_phys &&
        frame < g_slid_kernel_end_phys)
    {
        core::PanicWithValue("mm/frame_allocator",
                             "FreeFrame attempts to free a slid kernel-image frame (bug in caller)", frame);
    }
    if (g_slid_blob_end_phys > g_slid_blob_start_phys && frame >= g_slid_blob_start_phys &&
        frame < g_slid_blob_end_phys)
    {
        core::PanicWithValue("mm/frame_allocator",
                             "FreeFrame attempts to free a slid kernel-blob frame (bug in caller)", frame);
    }
    if (g_uefi_reserved_end_phys > g_uefi_reserved_start_phys && frame >= g_uefi_reserved_start_phys &&
        frame < g_uefi_reserved_end_phys)
    {
        core::PanicWithValue("mm/frame_allocator",
                             "FreeFrame attempts to free a UEFI reserved boot/page-table frame (bug in caller)", frame);
    }
    // Guard against freeing a frame that's currently in use as a
    // kernel page table. SplitPsPage allocates new PT frames during
    // ProtectKernelImage; any FreeFrame on one of those is a bug
    // that would corrupt kernel-half page tables and triple-fault.
    if (FrameAllocatorIsRegisteredKernelPt(frame))
    {
        core::PanicWithValue("mm/frame_allocator",
                             "FreeFrame attempts to free a kernel page-table frame (bug in caller)", frame);
    }
    const u64 index = frame >> kPageSizeLog2;
    // Documentation-of-invariant: by this point we've already checked
    // alignment, so `index` is the unique frame number for this
    // physical address. The bit we touch in the bitmap below is a
    // function of `index`, not `frame` directly; the assert pins the
    // expectation that the conversion is well-formed.
    DEBUG_ASSERT(frame == (index << kPageSizeLog2), "mm/frame_allocator", "frame⇄index round-trip mismatch");

    // Double-free detection (Class A in runtime-recovery-strategy.md).
    // Silently marking an already-free frame "free" would let the bit
    // stay set for a real allocation that happened after the first
    // free, corrupting the bitmap's view of reality. Halt loudly so
    // the guilty caller is visible in the panic banner rather than
    // manifesting later as a surprise double-allocation.
    //
    // Out-of-range indices already return "used" from BitmapIsUsed
    // by default, so they bypass this check — reserved memory past
    // the bitmap coverage is never actually freed.
    if (index < g_bitmap_frames && !BitmapIsUsed(index))
    {
        core::PanicWithValue("mm/frame_allocator", "FreeFrame on already-free frame (double-free?)", frame);
    }

    // Hardware-poison guard (mm/poison.h::IsFramePoisoned). A frame
    // that was tagged by the SRAR machine-check path (or a future
    // PFA / CMCI predictive-failure escalation) must NOT re-enter
    // the free pool — leaving the bitmap bit set as USED is
    // equivalent to never-allocating-from-it. The frame is leaked
    // for the remainder of the boot; persistence across reboots is
    // the rmap+/system/badmem-list follow-on documented in the
    // hwpoison research notes. Log per poisoned-free so the
    // operator can correlate boot-log entries with a known bad
    // DIMM cell. Critical: take this branch BEFORE the
    // PoisonFreedPage(0xDE) stamp below — writing 4 KiB into a
    // known-bad frame could fault (or worse, scribble adjacent
    // memory via a shared ECC line).
    if (IsFramePoisoned(frame))
    {
        KLOG_WARN_V("mm/frame_allocator", "FreeFrame dropping poisoned frame (kept out of pool) phys", frame);
        return;
    }

    // Freed-page poison (plan C2). Stamp 0xDE across the whole 4 KiB
    // page just before returning it to the bitmap. A use-after-free
    // reader sees an obviously stale pattern instead of plausible
    // stale data; the next AllocateFrame caller is expected to
    // initialise the page before reading. Cheap (one 4 KiB store
    // per free), unconditional. The page is reachable through the
    // higher-half direct map.
    PoisonFreedPage(PhysToVirt(frame), kPageSize);

    // ---- Per-CPU warm pool fast path ------------------------------
    // Park the freed frame on the running CPU's pool instead of
    // marking the bitmap bit clear. The bitmap bit stays set so a
    // peer CPU's slow-path scan can never hand the same frame out
    // twice. AllocateFrame's matching fast path will pop it back
    // (after re-zeroing) without a bitmap walk.
    {
        FramePoolIrqOff guard;
        const u32 cpu = cpu::CurrentCpuIdOrBsp();
        if (cpu < acpi::kMaxCpus)
        {
            FramePool& p = g_frame_pools[cpu];
            // The bitmap-based double-free panic above cannot see a
            // frame already parked in this pool (pool entries keep
            // the bitmap bit set by design). Scan the pool so a
            // double-free of a still-pooled frame halts loudly here
            // instead of being pushed twice and later handed to two
            // distinct owners.
            for (u32 j = 0; j < p.count; ++j)
            {
                if (p.frames[j] == frame)
                {
                    core::PanicWithValue("mm/frame_allocator",
                                         "FreeFrame on frame already in per-CPU pool (double-free?)", frame);
                }
            }
            if (p.count < kFramePoolDepth)
            {
                p.frames[p.count++] = frame;
                ++g_pool_free_hits;
                return;
            }
        }
    }

    BitmapMarkFree(index);
    if (index < g_next_hint)
    {
        g_next_hint = index;
    }
}

void FrameAllocatorDrainPools()
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    // Push every per-CPU pool entry back onto the bitmap. Visit each
    // pool in turn — the frame allocator is single-threaded today, so
    // walking peer pools without IPI/lock is fine. Once SMP makes
    // FreeFrame concurrent, this becomes "drain MY pool" + a broadcast
    // IPI that asks each peer to drain its own.
    for (u32 cpu = 0; cpu < acpi::kMaxCpus; ++cpu)
    {
        FramePool& p = g_frame_pools[cpu];
        while (p.count > 0)
        {
            const PhysAddr frame = p.frames[--p.count];
            const u64 index = frame >> kPageSizeLog2;
            BitmapMarkFree(index);
            if (index < g_next_hint)
            {
                g_next_hint = index;
            }
        }
    }
}

static core::Result<PhysAddr> AllocateContiguousFramesUnaccounted(u64 count)
{
    // Caller (the public wrapper below) holds g_frame_lock.
    if (count == 0)
    {
        return core::Err{core::ErrorCode::InvalidArgument};
    }
    if (count > g_alloc_ceiling_frames)
    {
        return core::Err{core::ErrorCode::OutOfMemory};
    }
    if (count == 1)
    {
        return AllocateFrameUnaccounted();
    }
    // Pool frames are bitmap=USED, so a multi-frame run that's
    // partially in some CPU's pool would be invisible to the
    // contiguous scan and produce a spurious OOM. Drain pools
    // before scanning so every parked frame is once again
    // reachable through the bitmap.
    FrameAllocatorDrainPools();
    // Test-only OOM injection mirrors the AllocateFrame path so multi-
    // frame allocations also exercise the failing leg.
    if (OomInjectionAppliesHere())
    {
        if (g_fail_after == 1)
        {
            g_fail_after = 0;
            g_fail_after_task = nullptr;
            return core::Err{core::ErrorCode::OutOfMemory};
        }
        --g_fail_after;
    }

    // Linear scan for a run of `count` consecutive free frames. v0: O(n).
    // Replace with a freelist of contiguous runs when allocation patterns
    // demand it (i.e., when we see the cost in profiles, not before).
    u64 run_start = 0;
    u64 run_len = 0;
    for (u64 frame = 0; frame < g_alloc_ceiling_frames; ++frame)
    {
        if (BitmapIsUsed(frame))
        {
            run_len = 0;
            continue;
        }
        if (run_len == 0)
        {
            run_start = frame;
        }
        ++run_len;
        if (run_len == count)
        {
            for (u64 f = run_start; f < run_start + count; ++f)
            {
                BitmapMarkUsed(f);
            }
            // Don't advance g_next_hint — single-frame allocations may still
            // find earlier free slots that this scan skipped over.
            return run_start << kPageSizeLog2;
        }
    }
    KLOG_WARN_V("mm/frame", "no contiguous run available; requested frames", count);
    return core::Err{core::ErrorCode::OutOfMemory};
}

static core::Result<PhysAddr> AllocateContiguousFramesInRangeUnaccounted(u64 count, PhysAddr max_phys)
{
    // Caller (the public wrapper below) holds g_frame_lock.
    if (count == 0)
    {
        return core::Err{core::ErrorCode::InvalidArgument};
    }
    if (count > g_alloc_ceiling_frames)
    {
        return core::Err{core::ErrorCode::OutOfMemory};
    }
    // max_phys == 0 == no upper bound, matching AllocateFrameInRange.
    // Either way the run must stay inside the direct map (the caller
    // will PhysToVirt the result) — clamp to the allocation ceiling,
    // not the full bitmap.
    u64 max_frames = g_alloc_ceiling_frames;
    if (max_phys != 0)
    {
        max_frames = max_phys >> kPageSizeLog2;
        if (max_frames > g_alloc_ceiling_frames)
            max_frames = g_alloc_ceiling_frames;
    }
    if (count > max_frames)
        return core::Err{core::ErrorCode::OutOfMemory};

    // Same linear scan as AllocateContiguousFrames, clamped at
    // max_frames so the WHOLE run sits strictly below max_phys (the
    // last frame in the run is at index max_frames-1, whose physical
    // base is (max_frames-1) << 12 — guaranteed < max_phys because
    // max_frames was rounded down).
    u64 run_start = 0;
    u64 run_len = 0;
    for (u64 frame = 0; frame < max_frames; ++frame)
    {
        if (BitmapIsUsed(frame))
        {
            run_len = 0;
            continue;
        }
        if (run_len == 0)
            run_start = frame;
        ++run_len;
        if (run_len == count)
        {
            for (u64 f = run_start; f < run_start + count; ++f)
                BitmapMarkUsed(f);
            return run_start << kPageSizeLog2;
        }
    }
    KLOG_WARN_V("mm/frame", "no in-range contiguous run available; requested frames", count);
    return core::Err{core::ErrorCode::OutOfMemory};
}

static void FreeContiguousFramesUnaccounted(PhysAddr base, u64 count)
{
    // Caller (the public wrapper below) holds g_frame_lock.
    if (base == kNullFrame || count == 0)
    {
        return;
    }
    const u64 first = base >> kPageSizeLog2;
    for (u64 i = 0; i < count; ++i)
    {
        const u64 idx = first + i;
        if (idx < g_bitmap_frames && !BitmapIsUsed(idx))
        {
            // Same double-free logic as FreeFrame. A run is treated
            // as "in use" iff every frame in it is in use; freeing a
            // run where any frame is already free means someone else
            // released part of it already — bitmap state is no longer
            // consistent with what the caller thought it owned.
            core::PanicWithValue("mm/frame_allocator", "FreeContiguousFrames: frame already free in run",
                                 idx << kPageSizeLog2);
        }
        // Freed-page poison (plan C2) — see FreeFrame for rationale.
        PoisonFreedPage(PhysToVirt(idx << kPageSizeLog2), kPageSize);
        BitmapMarkFree(idx);
    }
    if (first < g_next_hint)
    {
        g_next_hint = first;
    }
}

// ---- Public Allocate*/Free* entry points ------------------------------
// Thin wrappers over the *Unaccounted bodies above. The bodies call each
// other (AllocateFrame -> AllocateFrameNode, AllocateContiguousFrames(1)
// -> AllocateFrame, the hint-wrap retry) only through the *Unaccounted
// names, so each public call charges the task-scoped accounting window
// exactly once, for exactly the frames it handed out or took back.
//
// Each wrapper takes g_frame_lock (recursively: a caller that already
// holds it, such as the NUMA self-test, nests) and keeps it across both
// the body and AccountFrames, so the g_free_count change and the charge
// are one critical section. See g_acct_task for why that matters. This
// is the only lock acquire on the path; the bodies no longer take it.

core::Result<PhysAddr> AllocateFrameInRange(PhysAddr max_phys)
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    auto r = AllocateFrameInRangeUnaccounted(max_phys);
    if (r)
    {
        AccountFrames(1, /*allocated=*/true);
    }
    return r;
}

core::Result<PhysAddr> AllocateFrameNode(u8 node)
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    auto r = AllocateFrameNodeUnaccounted(node);
    if (r)
    {
        AccountFrames(1, /*allocated=*/true);
    }
    return r;
}

core::Result<PhysAddr> AllocateFrame()
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    auto r = AllocateFrameUnaccounted();
    if (r)
    {
        AccountFrames(1, /*allocated=*/true);
    }
    return r;
}

void FreeFrame(PhysAddr frame)
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    FreeFrameUnaccounted(frame);
    if (frame != kNullFrame)
    {
        AccountFrames(1, /*allocated=*/false);
    }
}

core::Result<PhysAddr> AllocateContiguousFrames(u64 count)
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    auto r = AllocateContiguousFramesUnaccounted(count);
    if (r)
    {
        AccountFrames(count, /*allocated=*/true);
    }
    return r;
}

core::Result<PhysAddr> AllocateContiguousFramesInRange(u64 count, PhysAddr max_phys)
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    auto r = AllocateContiguousFramesInRangeUnaccounted(count, max_phys);
    if (r)
    {
        AccountFrames(count, /*allocated=*/true);
    }
    return r;
}

void FreeContiguousFrames(PhysAddr base, u64 count)
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    FreeContiguousFramesUnaccounted(base, count);
    if (base != kNullFrame && count != 0)
    {
        AccountFrames(count, /*allocated=*/false);
    }
}

bool FrameAllocatorTaskAccountingBegin()
{
    sched::Task* const self = sched::CurrentTask();
    if (self == nullptr)
    {
        return false;
    }
    // One critical section: claim the single window slot, drain every
    // per-CPU pool into the bitmap, zero the counters and sample
    // g_free_count. No allocation or free can straddle the sample.
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    if (__atomic_load_n(&g_acct_task, __ATOMIC_RELAXED) != nullptr)
    {
        return false;
    }
    FrameAllocatorDrainPools();
    g_acct_task_allocated = 0;
    g_acct_task_freed = 0;
    g_acct_foreign_allocated = 0;
    g_acct_foreign_freed = 0;
    g_acct_free_frames_begin = g_free_count;
    __atomic_store_n(&g_acct_task, self, __ATOMIC_RELAXED);
    return true;
}

FrameTaskAccounting FrameAllocatorTaskAccountingEnd()
{
    // Owner-only read: nothing else writes g_acct_task while it is ours.
    KASSERT(__atomic_load_n(&g_acct_task, __ATOMIC_RELAXED) == sched::CurrentTask(), "mm/frame_allocator",
            "FrameAllocatorTaskAccountingEnd by a task that does not own the window");
    // Mirror of Begin: drain, sample g_free_count, read the counters and
    // close the window in one critical section, so every frame the end
    // sample sees leave the bitmap is already charged.
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    FrameAllocatorDrainPools();
    FrameTaskAccounting out{};
    out.task_allocated = g_acct_task_allocated;
    out.task_freed = g_acct_task_freed;
    out.foreign_allocated = g_acct_foreign_allocated;
    out.foreign_freed = g_acct_foreign_freed;
    out.free_frames_begin = g_acct_free_frames_begin;
    out.free_frames_end = g_free_count;
    __atomic_store_n(&g_acct_task, static_cast<sched::Task*>(nullptr), __ATOMIC_RELAXED);
    return out;
}

u64 TotalFrames()
{
    return g_total_frames;
}

u64 InstalledFrames()
{
    return g_installed_frames;
}

u64 FreeFramesCount()
{
    return g_free_count;
}

u64 HwReservedFrames()
{
    return g_hw_reserved_frames;
}

u64 KernelImageFrames()
{
    return g_kernel_image_frames;
}

// Counts free bitmap bits strictly below `max_phys`. Frames above
// `g_alloc_ceiling_frames` are never marked free, so none are counted.
u64 FreeFramesInRange(PhysAddr max_phys)
{
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    if (max_phys == 0)
        return g_free_count;
    u64 hi = max_phys >> kPageSizeLog2;
    if (hi > g_bitmap_frames)
        hi = g_bitmap_frames;
    if (g_bitmap == nullptr || hi == 0)
        return 0;

    u64 free_cnt = 0;
    const u64 full_bytes = hi >> 3;
    for (u64 b = 0; b < full_bytes; ++b)
    {
        const unsigned int free_bits = static_cast<unsigned int>(static_cast<u8>(~g_bitmap[b]));
        free_cnt += static_cast<u64>(__builtin_popcount(free_bits));
    }
    const u32 tail_bit = static_cast<u32>(hi & 7u);
    if (tail_bit != 0)
    {
        const u8 tail_mask = static_cast<u8>((1u << tail_bit) - 1u);
        const unsigned int free_bits = static_cast<unsigned int>(static_cast<u8>((~g_bitmap[full_bytes]) & tail_mask));
        free_cnt += static_cast<u64>(__builtin_popcount(free_bits));
    }
    return free_cnt;
}

u64 PeakUsedFrames()
{
    return g_peak_used_frames;
}

const void* MultibootInfoSnapshot()
{
    return g_multiboot_info_snapshot_size == 0 ? nullptr : g_multiboot_info_snapshot;
}

u64 MultibootInfoSnapshotSize()
{
    return g_multiboot_info_snapshot_size;
}

void FrameAllocatorSetFailAfter(u64 n_remaining)
{
    // Record who armed it so only this task's allocations consume the
    // injection. Disarming clears the owner too.
    g_fail_after_task = (n_remaining != 0) ? sched::CurrentTask() : nullptr;
    __atomic_store_n(&g_fail_after, n_remaining, __ATOMIC_RELAXED);
}

u64 FrameAllocatorGetFailAfter()
{
    return g_fail_after;
}

void FrameAllocatorOomInjectionSelfTest()
{
    // Sanity: injection must be disabled at entry.
    if (g_fail_after != 0)
    {
        PanicFrame("FrameAllocatorOomInjectionSelfTest: injection counter non-zero at entry");
    }
    // Inject OOM after exactly two successful allocations. The first
    // two AllocateFrame calls below succeed; the third returns
    // kNullFrame and the counter resets to 0.
    FrameAllocatorSetFailAfter(3);
    const PhysAddr a = AllocateFrame().value_or(kNullFrame);
    if (a == kNullFrame)
        PanicFrame("FrameAllocatorOomInjectionSelfTest: first AllocateFrame returned null");
    const PhysAddr b = AllocateFrame().value_or(kNullFrame);
    if (b == kNullFrame)
        PanicFrame("FrameAllocatorOomInjectionSelfTest: second AllocateFrame returned null");
    const PhysAddr c = AllocateFrame().value_or(kNullFrame);
    if (c != kNullFrame)
        PanicFrame("FrameAllocatorOomInjectionSelfTest: third AllocateFrame should have failed");
    if (g_fail_after != 0)
        PanicFrame("FrameAllocatorOomInjectionSelfTest: counter not consumed");

    // Subsequent allocations succeed (injection is disabled again).
    const PhysAddr d = AllocateFrame().value_or(kNullFrame);
    if (d == kNullFrame)
        PanicFrame("FrameAllocatorOomInjectionSelfTest: post-injection alloc failed");

    FreeFrame(a);
    FreeFrame(b);
    FreeFrame(d);

    arch::SerialWrite("[frame-test] OOM injection PASS\n");
}

void FrameAllocatorSelfTest()
{
    KLOG_TRACE_SCOPE("mm/frame", "FrameAllocatorSelfTest");
    SerialWrite("[mm] frame allocator self-test\n");

    const u64 free_before = g_free_count;

    const PhysAddr a = AllocateFrame().value_or(kNullFrame);
    const PhysAddr b = AllocateFrame().value_or(kNullFrame);
    const PhysAddr c = AllocateFrame().value_or(kNullFrame);

    if (a == kNullFrame || b == kNullFrame || c == kNullFrame)
    {
        PanicFrame("self-test: initial allocation returned null");
    }
    if (a == b || b == c || a == c)
    {
        PanicFrame("self-test: duplicate frames handed out");
    }

    SerialWrite("  alloc A    : ");
    SerialWriteHex(a);
    SerialWrite("\n");
    SerialWrite("  alloc B    : ");
    SerialWriteHex(b);
    SerialWrite("\n");
    SerialWrite("  alloc C    : ");
    SerialWriteHex(c);
    SerialWrite("\n");

    FreeFrame(a);
    FreeFrame(b);
    FreeFrame(c);

    // Pool frames stay bitmap=USED, so a fast-path absorption of the
    // three frees would leave g_free_count three short of baseline.
    // Drain pools before the check so the assertion reflects total
    // allocator state, not just the fraction in the bitmap.
    FrameAllocatorDrainPools();

    if (g_free_count != free_before)
    {
        PanicFrame("self-test: free count did not return to baseline");
    }

    // The hint was rewound to min(a,b,c) by the first Free, so the next
    // allocation should reuse the lowest freed frame.
    const PhysAddr reuse = AllocateFrame().value_or(kNullFrame);
    if (reuse != a && reuse != b && reuse != c)
    {
        PanicFrame("self-test: realloc did not reuse freed frame");
    }
    SerialWrite("  realloc    : ");
    SerialWriteHex(reuse);
    SerialWrite(" (reused A/B/C)\n");
    FreeFrame(reuse);

    // Contiguous-run allocation. The kernel heap depends on this returning
    // a base whose successor frames are also reserved — verify by probing
    // each frame index inside the run.
    constexpr u64 kRun = 8;
    const PhysAddr run_base = AllocateContiguousFrames(kRun).value_or(kNullFrame);
    if (run_base == kNullFrame)
    {
        PanicFrame("self-test: contiguous allocation returned null");
    }
    if ((run_base & (kPageSize - 1)) != 0)
    {
        PanicFrame("self-test: contiguous base not page-aligned");
    }
    for (u64 i = 0; i < kRun; ++i)
    {
        const u64 frame_index = (run_base >> kPageSizeLog2) + i;
        if (!BitmapIsUsed(frame_index))
        {
            PanicFrame("self-test: contiguous run has free frames inside it");
        }
    }
    SerialWrite("  contig x");
    SerialWriteHex(kRun);
    SerialWrite(" : ");
    SerialWriteHex(run_base);
    SerialWrite("\n");
    FreeContiguousFrames(run_base, kRun);

    // Freed-page poison (plan C2). Allocate a frame, scribble it
    // with a non-poison pattern, free it, then read the page back
    // through its direct-map alias and confirm every byte is
    // kFreedPagePoison. The verification has to happen BEFORE any
    // subsequent AllocateFrame: that path zeros the page before
    // returning it (info-leak hardening), which would wipe the
    // poison we are trying to observe. Reading freed memory via the
    // higher-half direct map is safe in this self-test scope — the
    // bitmap slot is free but the physical page hasn't been handed
    // out, and the direct map keeps the VA mapped.
    const PhysAddr poison_probe = AllocateFrame().value_or(kNullFrame);
    if (poison_probe == kNullFrame)
    {
        PanicFrame("self-test: poison-probe alloc failed");
    }
    auto* poison_va = static_cast<u8*>(PhysToVirt(poison_probe));
    for (u64 i = 0; i < kPageSize; ++i)
    {
        poison_va[i] = 0xAA;
    }
    FreeFrame(poison_probe);
    const auto* reread = static_cast<const u8*>(PhysToVirt(poison_probe));
    for (u64 i = 0; i < kPageSize; ++i)
    {
        if (reread[i] != kFreedPagePoison)
        {
            PanicFrame("self-test: freed-page poison not applied");
        }
    }
    SerialWrite("  page poison: verified 0xDE across 4 KiB freed page\n");

    SerialWrite("[mm] frame allocator self-test OK\n");
}

// ----------------------------------------------------------------------
// Kernel page-table frame registry
// ----------------------------------------------------------------------
// SplitPsPage allocates new 4 KiB PT frames during ProtectKernelImage
// and never frees them — they're live for the kernel's lifetime. A
// stale-pointer FreeFrame on one of those frames would zero / poison
// the PT, un-mapping every 4 KiB page it covers. The kernel-image
// guard above catches frees inside [_kernel_start_phys,
// _kernel_end_phys), but kernel PT frames live OUTSIDE that range
// (allocated by AllocateFrame post-init). Track them explicitly so
// FreeFrame can panic on any attempt to free one.
//
// 256 slots × 8 bytes = 2 KiB. A typical x86_64 kernel image with
// W^X protection split across .text/.rodata/.data/.bss takes ~10-20
// PTs (one per 2 MiB region the protection flags need to subdivide).
// 256 leaves headroom for future kernel-half mappings (per-CPU areas,
// MMIO arenas) without forcing a dynamic-grow path.
constexpr u32 kMaxKernelPtFrames = 256;
constinit PhysAddr g_kernel_pt_frames[kMaxKernelPtFrames] = {};
constinit u32 g_kernel_pt_count = 0;

void FrameAllocatorRegisterKernelPt(PhysAddr frame)
{
    if (frame == kNullFrame)
        return;
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    if (g_kernel_pt_count >= kMaxKernelPtFrames)
    {
        // Best-effort without logging under spinlock (`paging -> serial` cycle risk).
        return;
    }
    for (u32 i = 0; i < g_kernel_pt_count; ++i)
    {
        if (g_kernel_pt_frames[i] == frame)
            return;
    }
    g_kernel_pt_frames[g_kernel_pt_count++] = frame;
}

bool FrameAllocatorIsRegisteredKernelPt(PhysAddr frame)
{
    if (frame == kNullFrame)
        return false;
    sync::SpinLockRecursiveGuard g_lock(g_frame_lock);
    for (u32 i = 0; i < g_kernel_pt_count; ++i)
    {
        if (g_kernel_pt_frames[i] == frame)
            return true;
    }
    return false;
}

} // namespace duetos::mm
