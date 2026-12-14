#pragma once

#include "mm/frame_allocator.h"
#include "mm/zone.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — DMA-coherent buffer allocation (v0).
 *
 * The single primitive every device driver needs for ring buffers,
 * descriptor lists, command queues, and shared scratch. Wraps
 * `AllocateContiguousFramesInRange` (zone-clamped contiguous run)
 * with a kernel-virtual alias the CPU can read/write directly, and
 * the cache-maintenance hooks any future non-coherent platform port
 * (ARM64) will need to fill in.
 *
 *   x86_64 design choice — coherent direct-map alias
 *
 *   On x86_64 the PCIe interconnect snoops the CPU's caches; a DMA
 *   write from a device is observed by the CPU at the cached alias
 *   without an explicit invalidate, and a CPU write through the
 *   cached alias is seen by the device on its next read without an
 *   explicit flush. So `virt` here is the higher-half direct-map
 *   alias (cacheable WB), NOT a UC remap. This matches what Linux
 *   `dma_alloc_coherent()` returns on x86 (also cached). On ARM64
 *   the same call returns either a UC mapping or a non-coherent
 *   buffer with explicit cache maintenance — when DuetOS gets an
 *   ARM64 port, this TU is where the per-arch divergence lands.
 *
 *   `DmaSyncForDevice` / `DmaSyncForCpu` are therefore compiler
 *   barriers (mfence-equivalent) on x86_64. Drivers should still
 *   call them around every device-visible transition: it's the
 *   only way the same source compiles correctly on a future
 *   non-coherent port.
 *
 *   Direct-map size constraint
 *
 *   The boot direct map covers the first 1 GiB of physical RAM
 *   only. The frame-allocator bitmap reserves frames past that
 *   window as used (see `kernel/mm/frame_allocator.cpp` near the
 *   "frame past direct map" panic), so every frame the allocator
 *   actually hands out is reachable through `PhysToVirt` already.
 *   Dma (16 MiB) and Dma32 (4 GiB) zones sit comfortably inside
 *   this. If a future port grows the direct map (or adds a UC
 *   remap fallback), the v0 cached-only path here turns into the
 *   fast path and the slow path drops in alongside.
 *
 *   What this is NOT for
 *
 *   - Userland DMA. v0 keeps DMA buffer ownership in the kernel;
 *     userland reaches devices through the device's syscall
 *     surface (read/write/ioctl/mmap with explicit cap gating),
 *     not by mapping a coherent buffer into a process directly.
 *   - Scatter-gather descriptors. The first wave of consumers
 *     (Wi-Fi rings, AHCI command list, HDA CORB) all want a single
 *     contiguous region. S/G chains land when the second wave
 *     demands it.
 *
 *   Per-device DMA domains (DP-20)
 *
 *   A driver that owns a PCI function calls `DmaDeviceAttach` before it
 *   enables bus mastering and allocates every device-visible buffer
 *   through `AllocDmaCoherent(dev, ...)` (or registers a buffer it
 *   allocated itself with `DmaMapRange`). When the IOMMU runs in
 *   Strict mode with translation active, the IOMMU layer registers a
 *   `DmaIommuOps` table: attach creates an isolated per-device domain
 *   and every registered range is mapped into it, so the device can
 *   reach exactly its own buffers plus its firmware unity regions.
 *   The IOVA is the physical address (identity IOVA): `DmaBuffer::phys`
 *   stays the device-visible address and there is no IOVA allocator
 *   (Design-Decisions, DP-20). With no ops registered (no IOMMU,
 *   translation off, Passthrough, Off) every call below is pure
 *   bookkeeping and the buffers are identical to the two-argument
 *   allocator's.
 *
 *   mm/ does not include drivers/iommu: the ops table is the only seam,
 *   and host tests drive it with a fake.
 *
 * Context: kernel. Init() runs once after `PagingInit` + `KernelHeapInit`.
 * Allocations are safe from any kernel context that may sleep; the
 * underlying frame-allocator scan is O(n) but small at v0 RAM sizes.
 * Not safe to call from IRQ context (frame allocator is not yet
 * IRQ-locked). The per-device calls (attach/detach/map/unmap) are
 * process context only: they call into the IOMMU map path, which
 * allocates page-table frames and waits for IOTLB flushes. Only
 * `DmaRangeIsMapped` is lock-free and callable from any context.
 *
 * Locks: one registry spinlock (`g_dma_registry_lock`, dma.cpp) guards
 * slot and range-table mutation. It is never held across a
 * `DmaIommuOps` call, so the IOMMU's own locks never nest inside it.
 */

namespace duetos::mm
{

struct DmaDevice;

/// A coherent DMA buffer. `phys` is the device-visible address.
/// `virt` is the kernel-VA alias the CPU reads/writes through; on
/// x86_64 it's the cached higher-half direct map.
struct DmaBuffer
{
    PhysAddr phys; ///< Page-aligned physical base (device-visible).
    void* virt;    ///< Kernel-VA alias for CPU access.
    u64 bytes;     ///< Allocated size in bytes; rounded up to a multiple of kPageSize.
    Zone zone;     ///< Zone the allocation came from (for FreeDmaCoherent bookkeeping).
    /// Device whose domain maps this buffer (set by the device overload of
    /// AllocDmaCoherent). Non-owning; nullptr for the two-argument overload.
    DmaDevice* owner = nullptr;
};

/// Maximum distinct registered ranges per device. A map that would exceed
/// it fails closed (OutOfMemory) instead of silently not tracking.
inline constexpr u32 kDmaDeviceMaxRanges = 64u;
/// Maximum attached devices (matches the IOMMU's unified domain table).
inline constexpr u32 kDmaMaxDevices = 64u;
/// Faults from one device after which the IOMMU suppresses its fault
/// reporting (the device stays blocked; only the logging stops).
inline constexpr u64 kDmaFaultStormThreshold = 16u;

/// IOMMU seam. Registered by drivers/iommu when Strict translation comes up.
/// Every callback runs in process context with no dma.cpp lock held.
struct DmaIommuOps
{
    /// Create (or return) the isolated domain for the function; returns its id.
    ::duetos::core::Result<u16> (*attach)(u16 segment, u8 bus, u8 dev, u8 func, const char* tag);
    /// Identity-map [phys, phys+bytes) (page-aligned) into `domain`, RW or RO.
    ::duetos::core::Result<void> (*map)(u16 domain, PhysAddr phys, u64 bytes, bool write);
    /// Unmap [phys, phys+bytes) and wait for the IOTLB flush. An error means
    /// the device may still reach the range.
    ::duetos::core::Result<void> (*unmap)(u16 domain, PhysAddr phys, u64 bytes);
    /// Destroy `domain` fail-closed (device blocked afterwards).
    ::duetos::core::Result<void> (*detach)(u16 domain);
};

/// One registered device-visible range. Fields are written only under the
/// registry lock, inside the owning device's sequence-count window, and read
/// lock-free with atomic loads (see DmaRangeIsMapped).
struct DmaRangeEntry
{
    u64 start; ///< Page-aligned inclusive start; 0 with end 0 = empty slot.
    u64 end;   ///< Page-aligned exclusive end.
    u8 state;  ///< dma.cpp-internal slot state (free/pending/live/stuck).
};

/// Registry slot for one attached PCI function. Owned by dma.cpp; drivers hold
/// a non-owning pointer from DmaDeviceAttach and must not touch the fields.
struct DmaDevice
{
    bool in_use;
    bool attaching;   ///< Domain creation in flight (concurrent attach gets Busy).
    bool detaching;   ///< Teardown in flight (concurrent attach gets Busy, map gets BadState).
    bool isolated;    ///< True when an isolated IOMMU domain backs this device.
    bool quarantined; ///< Detach failed: ranges may still be reachable.
    u16 segment;
    u16 bdf;
    u16 domain_id;
    const char* tag; ///< Driver name (static storage), for fault lines.
    u32 seq;         ///< Sequence count over `ranges`; odd while a writer is inside.
    u64 fault_count; ///< DMA faults attributed to this device (atomic access).
    DmaRangeEntry ranges[kDmaDeviceMaxRanges];
};

/// Register (or clear with nullptr) the IOMMU seam. The table must have
/// static storage duration.
void DmaSetIommuOps(const DmaIommuOps* ops);

/// Claim the registry slot for `segment:bus:dev.func`. Idempotent per BDF
/// (returns the existing slot). With IOMMU ops registered it creates the
/// isolated domain; that failure is returned and the driver must not bind.
/// Errors: InvalidArgument (dev >= 32 or func >= 8), OutOfMemory (registry
/// full), BadState (a quarantined slot for this BDF), Busy (another attach of
/// the same BDF is creating its domain, or a detach of it is still tearing the
/// domain down: the slot is about to be released and must not be handed out),
/// or the IOMMU's error. `created_out` (optional) is set true when this call
/// claimed a fresh slot and false when it returned the BDF's existing one, so a
/// probe that bails out releases only an identity it created (a driver that
/// re-probes while keeping its domain must not lose it).
::duetos::core::Result<DmaDevice*> DmaDeviceAttach(u16 segment, u8 bus, u8 dev, u8 func, const char* tag,
                                                   bool* created_out = nullptr);

/// Unmap every registered range and destroy the domain fail-closed. On any
/// IOMMU failure the slot stays claimed and quarantined (ranges that failed
/// to unmap remain registered so FreeDmaCoherent keeps leaking them).
void DmaDeviceDetach(DmaDevice* dev);

/// Allocate like the two-argument overload, then map the page-rounded range
/// read/write into `dev`'s domain. On map failure the error is returned and
/// the frames are freed only if the rollback unmap proved the device cannot
/// reach them; otherwise they are leaked (see DmaMapRange). The returned
/// buffer's `owner` is `&dev`.
::duetos::core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice& dev, u64 bytes, Zone zone);

/// Register [phys, phys+bytes) (rounded out to pages) as reachable by `dev`.
/// For buffers the driver allocated itself. Fails closed (OutOfMemory) when
/// the per-device table is full. An IOMMU map error may come after some
/// page-table entries were already written (e.g. the IOTLB flush failed), so
/// the range is unmapped again before the error is returned; if that rollback
/// also fails the range stays registered as stuck. Either way the caller
/// releases the memory only through DmaUnmapRange / FreeDmaCoherent (NotFound
/// = the rollback succeeded and the memory is free to reuse; any other error =
/// leak it).
::duetos::core::Result<void> DmaMapRange(DmaDevice& dev, PhysAddr phys, u64 bytes, bool write);

/// Remove a range previously registered with exactly the same (page-rounded)
/// bounds. NotFound if no such range; any other error means the device may
/// still reach the range and the caller must not reuse the memory. A failed
/// IOMMU unmap is never reported as NotFound (a backend NotFound becomes
/// IoError) and leaves the range stuck, so a retry unmaps again. Busy when
/// the range is registered but another thread is mapping or unmapping it right
/// now (e.g. a concurrent DmaDeviceDetach): its hardware state is not settled,
/// so it is not safe to free.
::duetos::core::Result<void> DmaUnmapRange(DmaDevice& dev, PhysAddr phys, u64 bytes);

/// True iff `dev` can reach every byte of [phys, phys+bytes): always true for
/// a non-isolated device; for an isolated one, the union of its live ranges
/// must cover the span (adjacent ranges coalesce). Lock-free; any context,
/// including panic: the sequence-count retry is bounded, and a reader that
/// never sees a settled table (a CPU frozen inside a writer window) answers
/// false, which makes callers bounce or refuse instead of hanging.
bool DmaRangeIsMapped(const DmaDevice& dev, PhysAddr phys, u64 bytes);

/// True when an isolated IOMMU domain backs `dev`.
bool DmaDeviceIsolated(const DmaDevice& dev);

/// Count one DMA fault against the attached device `segment:bdf` and return
/// its tag (nullptr when no driver attached it). `count_out` receives the
/// device's new fault count (0 when unattached). IRQ-safe (atomic only).
const char* DmaDeviceNoteFault(u16 segment, u16 bdf, u64* count_out);

#if defined(DUETOS_HOST_TEST)
/// Clear the registry and the ops pointer.
void DmaResetForHostTest();
#endif

/// Allocate `bytes` of physically-contiguous DMA-coherent memory in
/// `zone`. `bytes` is rounded up to the next page boundary; the
/// resulting buffer is zeroed before return (no info-leak from
/// previous owners).
///
/// Returns `ErrorCode::InvalidArgument` if `bytes == 0` or `zone` is
/// out of range; `ErrorCode::OutOfMemory` if no in-range contiguous
/// run is free; `ErrorCode::Unsupported` for `Zone::Mmio` (which has
/// no backing pool by design).
::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64 bytes, Zone zone);

/// Return a buffer previously obtained from `AllocDmaCoherent`.
/// Idempotent w.r.t. a default-constructed `DmaBuffer{}` (no-op).
/// Mismatched `bytes` is a kernel bug — frames outside the original
/// run will be marked free silently (matches `FreeContiguousFrames`).
/// When `buf.owner` is set the range is unmapped from the owner's domain
/// (IOTLB flush waited for) BEFORE the frames are released; if that unmap
/// fails the frames are deliberately leaked (WARN) so the device can never
/// write into reused memory.
void FreeDmaCoherent(const DmaBuffer& buf);

/// Synchronise CPU writes so the device will observe them on its
/// next read of `[offset, offset+len)`. On x86_64 this is a
/// compiler/CPU memory barrier (mfence) — PCIe snoops the cache.
/// Required for portability to future non-coherent architectures.
void DmaSyncForDevice(const DmaBuffer& buf, u64 offset, u64 len);

/// Synchronise so CPU reads of `[offset, offset+len)` observe
/// writes the device performed via DMA. On x86_64 this is a
/// compiler/CPU memory barrier (lfence) — see DmaSyncForDevice.
void DmaSyncForCpu(const DmaBuffer& buf, u64 offset, u64 len);

/// Boot-time self-test. Allocates + writes a marker pattern + frees
/// in each viable zone (Dma, Dma32, Normal); asserts that the
/// per-zone physical-address ceiling holds; asserts that
/// `Zone::Mmio` cleanly returns `NotSupported`. Panics on mismatch.
void DmaSelfTest();

} // namespace duetos::mm
