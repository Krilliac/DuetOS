#pragma once

#include "util/result.h"
#include "util/types.h"

namespace duetos::mm
{
struct DmaDevice;
} // namespace duetos::mm

/*
 * DuetOS block device layer — v0.
 *
 * A uniform interface above every backend that exposes sector-
 * addressable storage: the RAM-backed test device today, plus
 * NVMe / AHCI when those land. Higher layers (GPT parser,
 * filesystem drivers, a future VFS mount path) go through this
 * interface and never talk to a specific driver.
 *
 * Design:
 *   - Synchronous I/O. A call returns when the sectors have
 *     been read / written (or on error). Polling-style for v0;
 *     an async variant can be added as an alternate entry point
 *     when a driver actually benefits from it (NVMe completion
 *     IRQ, AHCI command slot parallelism).
 *   - Flat registry. `BlockDeviceRegister` hands out handles
 *     (opaque `u32`) indexing into a fixed-size table. No
 *     dynamic allocation inside the layer itself.
 *   - Driver-supplied vtable. Backends implement `Ops` and
 *     hand in a `void* cookie` they own. The layer does not
 *     own the backend's state.
 *
 * Invariants:
 *   - `lba + count <= sector_count`. Violating it is a
 *     programming error; callers get -1 back and a log line.
 *   - `buffer` is kernel-virtual and large enough to hold
 *     `count * sector_size` bytes. No driver checks this; a
 *     short buffer will corrupt kernel memory.
 *   - Callers may pass ANY kernel-virtual buffer (stack, .bss,
 *     heap). A backend that DMAs straight from the caller's
 *     buffer sets `BlockDesc::requires_direct_map_buffer`; the
 *     layer then guarantees its read/write op only ever sees a
 *     buffer for which `BlockBufferIsDmaDirect` holds (inside
 *     the kernel direct map and physically contiguous): any
 *     other buffer (kernel stacks live at 0xFFFFFFFFE0000000,
 *     outside the 1 GiB window) is bounced through KMalloc
 *     chunks. Backends that stage or bounce internally (NVMe,
 *     SDHCI), RAM devices, partition views and composite
 *     arrays (which re-enter the layer per member) leave the
 *     flag clear and take any kernel VA. Flagged backends still
 *     refuse, never panic on, a non-direct-map buffer.
 *   - Per-device DMA domains (DP-20): a flagged backend that also sets
 *     `BlockDesc::dma_device` to an IOMMU-isolated mm::DmaDevice can only
 *     reach buffers registered in its domain. The layer then also bounces
 *     every direct-map buffer that `mm::DmaRangeIsMapped` does not cover,
 *     through one 64 KiB per-device bounce buffer allocated with
 *     `mm::AllocDmaCoherent(dev, ...)` (so it is in the domain). Cost: in
 *     Strict mode AHCI and virtio-blk copy every transfer, because callers
 *     pass arbitrary direct-map buffers; nothing is mapped per I/O. The
 *     bounce buffer is taken with a try-lock; a second concurrent I/O on the
 *     same device falls back to a per-call domain buffer (map + unmap).
 *   - Kernel buffers only: no syscall hands a user pointer to
 *     BlockDeviceRead/Write; the bounce copy is a plain kernel
 *     memcpy, not a user-copy.
 *
 * Sector size: each device reports its native size. Most SSDs
 * are 512-byte-emulated; NVMe may report 4096. Callers use the
 * reported size, never hardcode 512.
 */

namespace duetos::drivers::storage
{

inline constexpr u32 kBlockHandleInvalid = 0xFFFFFFFFu;
inline constexpr u32 kBlockMaxDevices = 64u;

struct BlockOps;

/// Opaque descriptor a driver hands to `BlockDeviceRegister`.
/// The layer copies this into its registry — the pointer does
/// not need to outlive the call.
struct BlockDesc
{
    /// Short name for log lines: "ram0", "nvme0n1", etc.
    /// Caller-owned; must outlive the registered entry.
    const char* name;
    /// Vtable pointer. See `BlockOps` below.
    const BlockOps* ops;
    /// Driver-private cookie handed back to ops on every call.
    void* cookie;
    /// Native sector size in bytes. Typically 512 or 4096.
    u32 sector_size;
    /// Total addressable sector count.
    u64 sector_count;
    /// True iff backed solely by volatile RAM (ramdisk, RAM-backed partition,
    /// or composite array whose members are all RAM-backed). Checked by
    /// `BootNoDiskWrite()` alongside `ops == &kRamBlockOps`.
    bool is_ram_backed = false;
    /// True iff the backend hands `mm::VirtToPhys(buf)` straight to the
    /// device (AHCI, virtio-blk). The layer then bounces every buffer that
    /// fails `BlockBufferIsDmaDirect`. See the header comment.
    bool requires_direct_map_buffer = false;
    /// DMA identity of the backend's PCI function (non-owning; outlives the
    /// registration). Consulted only with `requires_direct_map_buffer`: when
    /// the device is IOMMU-isolated, unregistered buffers are bounced through
    /// its per-device bounce buffer. nullptr keeps the KMalloc bounce path.
    mm::DmaDevice* dma_device = nullptr;
};

/// Back-end implementation vtable. Each driver provides one
/// static instance and passes its address to `BlockDeviceRegister`.
struct BlockOps
{
    /// Read `count` sectors starting at `lba` into `buf`.
    /// Returns 0 on success, -1 on any failure (bounds, device
    /// not ready, hardware error). The layer validates bounds
    /// before dispatch, so drivers only need to handle device-
    /// specific errors.
    i32 (*read)(void* cookie, u64 lba, u32 count, void* buf);
    /// Write `count` sectors starting at `lba` from `buf`.
    /// Same return contract as `read`. May be nullptr on
    /// read-only devices — the layer returns -1 without
    /// calling through.
    i32 (*write)(void* cookie, u64 lba, u32 count, const void* buf);
    /// Optional flush hook. Returns 0 once every completed write
    /// is durable, -1 on any failure, or `kBlockFlushUnsupported`
    /// when the device has no flush command (completed writes may
    /// still sit in a volatile cache). May be nullptr: the layer
    /// treats absent flush as "nothing to flush" and returns 0
    /// without calling through, so only RAM / read-only backends
    /// may omit it. Filesystem drivers call this at commit points
    /// (fsync, journal close) so the device persists any
    /// in-flight writes before the call returns.
    i32 (*flush)(void* cookie);
    /// Optional discard hook — tells the device that the given
    /// LBA range no longer holds caller-meaningful data (file
    /// unlink, freed cluster, freed inode block). On NVMe the
    /// backend issues a Dataset Management Deallocate command
    /// (opcode 0x09 with the AD bit); on AHCI it's DATA SET
    /// MANAGEMENT with feature TRIM (0x06 / feature 0x01); on
    /// virtio-blk it's VIRTIO_BLK_T_DISCARD. Optional because
    /// non-SSD backends (RAM disk, spinning HDD without TRIM
    /// support) have nothing useful to do. Absent discard = the
    /// block layer returns 0 without calling through, mirroring
    /// the flush contract. Returns 0 on success, -1 on failure.
    i32 (*discard)(void* cookie, u64 lba, u32 count);
};

/// Register a backend. Returns a handle index in `0 .. kBlockMaxDevices-1`,
/// or `kBlockHandleInvalid` if all `kBlockMaxDevices` slots are currently
/// live. Unregistered slots are reclaimed once the high-water mark reaches
/// capacity, with monotonic per-slot generation bumps so callers can detect
/// ABA slot reuse.
u32 BlockDeviceRegister(const BlockDesc& desc);

/// Live hot-unplug detach: mark `handle` dead, bump its slot generation,
/// invalidate any owned-region and write-guard entries bound to `handle`,
/// and detach any child partition views referencing `handle`. Subsequent
/// I/O calls on `handle` fail fast with `-1`. Idempotent: returns false if
/// `handle` is already invalid or detached.
bool BlockDeviceUnregister(u32 handle);

/// Hot-reattach a backend. If `prev_handle` refers to a detached (`!alive`)
/// slot, reclaims that exact slot index (bumping its generation); otherwise
/// falls back to `BlockDeviceRegister(desc)`. Returns the live handle or
/// `kBlockHandleInvalid` on invalid descriptor / full registry.
u32 BlockDeviceReattach(u32 prev_handle, const BlockDesc& desc);

/// High-water device slot count (`0 .. kBlockMaxDevices`). Handles in
/// `0 .. count-1` are inspected by callers; check `BlockDeviceIsAlive(h)`
/// to skip hot-unplugged slots.
u32 BlockDeviceCount();

/// Number of currently live (`alive == true`) block devices.
u32 BlockDeviceAliveCount();

/// True iff `handle` is within bounds and currently live (not hot-unplugged).
bool BlockDeviceIsAlive(u32 handle);

/// Monotonic per-slot generation counter. Bumps on every register, detach,
/// and reattach (skipping 0 on wrap). Returns 0 for out-of-range handles.
u32 BlockDeviceGeneration(u32 handle);

/// Lock-free, panic-safe live generation snapshot for `handle`. Returns 0 when
/// `handle` is out of range or not currently alive; otherwise returns the
/// slot's current non-zero generation. Safe to call from panic/trap context
/// without taking `g_slots_lock`.
u32 BlockDeviceLiveGenerationPanic(u32 handle);

// -------------------------------------------------------------------
// Freestanding slot-registry state machine (host-testable).
//
// Owns the flat `kBlockMaxDevices` table, `alive` gating, slot reclaim,
// and monotonic per-slot generation counters backing `BlockDeviceRegister`,
// `BlockDeviceUnregister`, and `BlockDeviceReattach` in `block.cpp`.
// -------------------------------------------------------------------

struct BlockSlotEntry
{
    BlockDesc desc;
    bool alive;
    u32 generation;
};

struct BlockSlotTable
{
    BlockSlotEntry entries[kBlockMaxDevices] = {};
    u32 high_water = 0;

    static constexpr u32 NextGeneration(u32 cur)
    {
        const u32 next = cur + 1u;
        return (next == 0u) ? 1u : next;
    }

    static constexpr bool ValidDesc(const BlockDesc& desc)
    {
        return desc.ops != nullptr && desc.ops->read != nullptr && desc.sector_size != 0u && desc.sector_count != 0u;
    }

    constexpr void Reset()
    {
        high_water = 0u;
        for (u32 i = 0u; i < kBlockMaxDevices; ++i)
        {
            entries[i].desc = {};
            entries[i].alive = false;
            entries[i].generation = 0u;
        }
    }

    [[nodiscard]] constexpr bool IsAlive(u32 handle) const { return handle < high_water && entries[handle].alive; }

    [[nodiscard]] constexpr u32 Generation(u32 handle) const
    {
        return (handle < kBlockMaxDevices) ? entries[handle].generation : 0u;
    }

    [[nodiscard]] constexpr u32 AliveCount() const
    {
        u32 n = 0u;
        for (u32 i = 0u; i < high_water; ++i)
        {
            if (entries[i].alive)
                ++n;
        }
        return n;
    }

    constexpr u32 Register(const BlockDesc& desc)
    {
        if (!ValidDesc(desc))
            return kBlockHandleInvalid;
        u32 slot = kBlockHandleInvalid;
        if (high_water < kBlockMaxDevices)
        {
            slot = high_water;
            ++high_water;
        }
        else
        {
            for (u32 i = 0u; i < kBlockMaxDevices; ++i)
            {
                if (!entries[i].alive)
                {
                    slot = i;
                    break;
                }
            }
        }
        if (slot == kBlockHandleInvalid)
            return kBlockHandleInvalid;
        entries[slot].desc = desc;
        entries[slot].generation = NextGeneration(entries[slot].generation);
        entries[slot].alive = true;
        return slot;
    }

    constexpr bool Unregister(u32 handle)
    {
        if (!IsAlive(handle))
            return false;
        entries[handle].alive = false;
        entries[handle].generation = NextGeneration(entries[handle].generation);
        // Keep `entries[handle].desc` intact until slot reuse so a racing
        // reader can never observe a torn `{ops != nullptr, cookie == nullptr}` pair.
        return true;
    }

    /// Runtime capacity change of a live slot (virtio-blk config-change
    /// interrupt, NVMe namespace resize, ...). Rejects dead/out-of-range
    /// handles and a zero count. The generation is NOT bumped: the slot
    /// still names the same device, only its addressable range moved.
    constexpr bool UpdateCapacity(u32 handle, u64 new_sector_count)
    {
        if (!IsAlive(handle) || new_sector_count == 0u)
            return false;
        entries[handle].desc.sector_count = new_sector_count;
        return true;
    }

    constexpr u32 Reattach(u32 prev_handle, const BlockDesc& desc)
    {
        if (!ValidDesc(desc))
            return kBlockHandleInvalid;
        if (prev_handle < high_water && !entries[prev_handle].alive)
        {
            entries[prev_handle].desc = desc;
            entries[prev_handle].generation = NextGeneration(entries[prev_handle].generation);
            entries[prev_handle].alive = true;
            return prev_handle;
        }
        return Register(desc);
    }
};

/// Device-info accessors. Safe to call with any handle; on an
/// invalid handle the string accessors return "<invalid>" and
/// the numeric accessors return 0.
const char* BlockDeviceName(u32 handle);
u32 BlockDeviceSectorSize(u32 handle);
u64 BlockDeviceSectorCount(u32 handle);
/// Update a live device's addressable sector count after the backend
/// observed a runtime resize. Every later Read/Write/Discard bounds-checks
/// against the new value (a shrink makes I/O past the new end fail with -1;
/// partition views keep their own range and fail through the parent's
/// check). Returns false for a dead handle or `new_sector_count == 0`.
/// IRQ-safe (takes only the IRQ-saving registry spinlock, never logs), so
/// a driver may call it straight from its config-change ISR.
bool BlockDeviceUpdateCapacity(u32 handle, u64 new_sector_count);
bool BlockDeviceIsWritable(u32 handle);

/// True when `handle` is volatile RAM-backed (ramdisk, RAM-backed partition,
/// or a composite block device constructed strictly from RAM-backed members).
bool BlockDeviceIsRamBacked(u32 handle);

/// True when `handle` is a partition-view block device created by
/// `PartitionBlockDeviceCreate` (LBA-translation wrapper over a
/// parent disk). Useful for callers (e.g. runtime health checks)
/// that need to reason about raw-disk LBAs and should ignore
/// partition-relative LBA 0/1.
bool BlockDeviceIsPartition(u32 handle);

/// When `handle` is a partition view, writes its parent handle and its first
/// LBA on that parent (one level; a view over a view reports the inner view)
/// and returns true. False for a whole disk, a RAM device or a dead handle;
/// the outputs are then untouched. Used to tie a FAT32 volume to its GPT
/// partition entry (fs/system_volume.cpp). Task or IRQ context (snapshot
/// under the registry spinlock, no allocation).
bool BlockDevicePartitionOf(u32 handle, u32* parent_out, u64* first_lba_out);

/// Read `count` sectors starting at `lba` into `buf`. Returns
/// 0 on success, -1 on failure. The layer bounds-checks lba +
/// count against sector_count before dispatch.
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf);

/// Generation-checked read: atomically validates under the slot lock that
/// `handle` is live at `expected_generation` (0 is refused)
/// before snapshotting the descriptor and bounds-checking. Returns -1 on any
/// mismatch, detach, or I/O error.
i32 BlockDeviceReadForGeneration(u32 handle, u32 expected_generation, u64 lba, u32 count, void* buf);

/// Result-shaped sibling of `BlockDeviceRead`. Maps the legacy
/// -1 return to `ErrorCode::IoError`; success is `Result<void>`.
inline ::duetos::core::Result<void> TryBlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (BlockDeviceRead(handle, lba, count, buf) < 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    return {};
}

/// Symmetric write. Returns -1 on read-only devices or on
/// out-of-range lba. Write-guard rules are consulted before
/// dispatch: a write covering any sensitive LBA gets logged
/// (Advisory mode) or refused with -1 (Deny mode).
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf);

/// Generation-checked write: atomically validates `handle` is live at
/// `expected_generation`, snapshots the descriptor, checks bounds, write-guard
/// rules, install grant, and owned-region policy under one slot lock hold.
i32 BlockDeviceWriteForGeneration(u32 handle, u32 expected_generation, u64 lba, u32 count, const void* buf);

/// Result-shaped sibling of `BlockDeviceWrite`. `-1` becomes
/// `IoError`. A more specific code (PermissionDenied when the
/// write-guard denies, BadState for read-only devices) is a
/// follow-up once `BlockDeviceWrite` itself returns a typed
/// failure internally.
inline ::duetos::core::Result<void> TryBlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (BlockDeviceWrite(handle, lba, count, buf) < 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    return {};
}

/// `BlockDeviceFlush` status: the device offers no flush / cache barrier
/// (e.g. virtio-blk without VIRTIO_BLK_F_FLUSH, which may report a write
/// complete before committing it). Completed writes are NOT known durable
/// and crash ordering is not guaranteed, but nothing failed: callers treat it
/// as "no barrier available" and carry on, never as an I/O error. The layer
/// logs one WARN per device the first time it is returned.
inline constexpr i32 kBlockFlushUnsupported = 1;

/// Flush any in-flight writes on `handle`. Returns:
///   0                       every completed write is durable (also when the
///                           backend has no flush op: RAM / read-only), and
///                           under `no-disk-write` (writes are suppressed, so
///                           there is nothing to make durable);
///   kBlockFlushUnsupported  the device has no flush command (see above);
///   negative                I/O error.
/// Partition views and arrays pass the status through. Filesystem drivers
/// call this at commit points and test `< 0` for failure.
i32 BlockDeviceFlush(u32 handle);
i32 BlockDeviceFlushForGeneration(u32 handle, u32 expected_generation);

/// Hint to the device that sectors [lba, lba+count) no longer
/// hold caller-meaningful data. Called when a filesystem frees
/// blocks (unlink, truncate-shrink, mkfs). The block layer
/// bounds-checks and consults the write-guard before dispatch —
/// a discard touching a guarded LBA is denied just like a write.
/// Returns 0 on success (including no-op success when the
/// backend doesn't implement discard), -1 on failure.
///
/// The discard is a HINT: every backend is free to drop it on
/// the floor. Callers must NOT assume the bytes read back as
/// zero (NVMe DSM Deallocate may return either the old bytes
/// or all-zeros, controller's choice; AHCI TRIM is similar).
i32 BlockDeviceDiscard(u32 handle, u64 lba, u32 count);
i32 BlockDeviceDiscardForGeneration(u32 handle, u32 expected_generation, u64 lba, u32 count);

/// True iff the backend behind `handle` exposes a non-null
/// discard hook. Filesystem drivers query this to decide whether
/// to attempt batch trim at all — saves the loop overhead on
/// backends that wouldn't do anything with the hint.
bool BlockDeviceSupportsDiscard(u32 handle);

/// Saturating counters surfacing the block layer's discard
/// activity since boot. `Issued` counts every accepted
/// BlockDeviceDiscard call (including no-op-success on backends
/// without a discard hook); `Sectors` counts the total sectors
/// the FS layer asked us to deallocate. Useful for triage when
/// a "did my fstrim actually run?" question comes up — and for
/// the storage selftest to verify a hint round-trips at least
/// once on every boot.
u64 BlockDiscardIssuedCount();
u64 BlockDiscardSectorsHinted();

// -------------------------------------------------------------------
// Write-guard for sensitive LBAs.
//
// Blocks writes to MBR (LBA 0), GPT primary header (LBA 1),
// and any range explicitly armed by a caller. The gate applies
// at the `BlockDeviceWrite` boundary so every backend (AHCI,
// NVMe, RAM) is covered. A bootkit that writes via any of
// those channels now hits the deny.
//
// Modes:
//   Off      — no gating. Default at boot until armed.
//   Advisory — log every sensitive-LBA write, let it through.
//   Deny     — refuse every sensitive-LBA write; return -1.
//              Flipped on by the health subsystem after any
//              security-critical finding, or manually via the
//              `blockguard deny` shell command.
// -------------------------------------------------------------------

enum class WriteGuardMode : u8
{
    Off = 0,
    Advisory,
    Deny,
};

/// Current write-guard mode. Cheap read.
WriteGuardMode BlockWriteGuardMode();

/// Flip the guard mode. Logs the transition.
void BlockWriteGuardSetMode(WriteGuardMode m);

/// Atomically promote write-guard mode from Off to Advisory under the block
/// slot lock. No-op when already Advisory or Deny (never downgrades). Returns
/// true iff the transition Off -> Advisory occurred.
bool BlockWriteGuardPromoteOffToAdvisory();

/// Arm a rule: writes to [first_lba, first_lba + count) on
/// `handle` (or kBlockHandleInvalid for "every device") are
/// subject to the current guard mode. Up to 64 rules cached.
void BlockWriteGuardAddRule(u32 handle, u64 first_lba, u32 count, const char* tag);

/// Arm a rule atomically against a specific live slot generation (under the
/// block slot lock). Returns false without installing a rule if `handle` is
/// invalid, detached, or its generation no longer matches `expected_gen`, or
/// if the 64-entry rule table is full. Deduplicates an already active rule
/// matching `(handle, first_lba, count)`.
[[nodiscard]] bool BlockWriteGuardAddRuleForGeneration(u32 handle, u32 expected_gen, u64 first_lba, u32 count,
                                                       const char* tag);

/// How many writes have been refused since boot.
u64 BlockWriteGuardDenyCount();

/// Scoped, kernel-owned install grant (see install_grant.h). While one is
/// held, writes BY THE TASK THAT CONSTRUCTED IT to the boot-sector / GPT
/// guard rules of its ONE bound whole 512-byte-sector disk pass the guard
/// even under Deny; writes from any other task, every other device,
/// discards, and all writes outside the grant's lifetime stay governed by
/// the policy. At most one grant exists system-wide; acquisition fails
/// (`Held()` false) when another is active, the handle is dead, it is a
/// partition view, or there is no current task. The grant ends in the
/// destructor (RAII, also on every error return) or when the device is
/// detached. Only the admin-gated disk installer constructs one
/// (fs/installer.cpp). Not copyable or movable. Task context; construct and
/// destroy on the same task.
class BlockInstallGrant
{
  public:
    /// `expected_generation` is `BlockDeviceGeneration(handle)` sampled when the
    /// caller validated the device; a slot reused since then is refused.
    BlockInstallGrant(u32 handle, u32 expected_generation);
    ~BlockInstallGrant();
    BlockInstallGrant(const BlockInstallGrant&) = delete;
    BlockInstallGrant& operator=(const BlockInstallGrant&) = delete;
    [[nodiscard]] bool Held() const { return m_held; }

  private:
    u32 m_handle = kBlockHandleInvalid;
    u32 m_generation = 0;
    u64 m_owner_task = 0;
    bool m_held = false;
};

/// Consume the install-grant mark for guarded LBA `lba` (0 or 1) of
/// whole-disk `handle`: true and `*out_hash` = the FNV-1a hash of the sector
/// a SUCCESSFUL grant write by the grant's owner task put there (plus
/// `*out_generation` = the slot generation bound when the mark was recorded,
/// if non-null). False when no such write landed at that LBA during the live
/// grant (a failed write, a write by another task, or a grant that has since
/// ended leave no mark). The disk-health checker's install window
/// (diag/runtime_checker.h BootSectorInstallWindow) is the one consumer; it
/// re-baselines only to this hash and generation. Any context; takes the block
/// slot lock.
bool BlockInstallAuthorizedHashTake(u32 handle, u32 lba, u64* out_hash, u32* out_generation = nullptr);

/// Overflow-safe interval overlap check for [a_start, a_start + a_len) and
/// [b_start, b_start + b_len). Returns false if either range is empty; clamps
/// half-open ends at UINT64_MAX instead of wrapping around 64 bits.
constexpr bool BlockRangesOverlap(u64 a_start, u64 a_len, u64 b_start, u64 b_len)
{
    if (a_len == 0 || b_len == 0)
    {
        return false;
    }
    const u64 a_span = a_len - 1;
    const u64 b_span = b_len - 1;
    const u64 a_last = (a_span > ~0ULL - a_start) ? ~0ULL : (a_start + a_span);
    const u64 b_last = (b_span > ~0ULL - b_start) ? ~0ULL : (b_start + b_span);
    return a_start <= b_last && b_start <= a_last;
}

/// True iff `[buf, buf + bytes)` lies wholly inside the kernel direct map
/// `[kKernelVirtualBase, kKernelVirtualBase + kDirectMapBytes)` AND is
/// physically contiguous, i.e. a DMA backend may hand it to the device as one
/// range starting at `mm::VirtToPhys(buf)`. The direct map is linear except
/// over the KASLR-slid kernel image window, so a buffer straddling that
/// window's edge is rejected. Rejects null, empty and wrapping ranges. Pure
/// arithmetic (one translation per page); safe from any context.
bool BlockBufferIsDmaDirect(const void* buf, u64 bytes);

/// The bounce decision BlockDeviceRead/Write make for `count` sectors of
/// device `d` at `buf`: true iff `d.requires_direct_map_buffer` and either the
/// buffer fails `BlockBufferIsDmaDirect`, or `d.dma_device` is IOMMU-isolated
/// and `mm::DmaRangeIsMapped` does not cover the buffer's physical range.
bool BlockDescNeedsDmaBounce(const BlockDesc& d, const void* buf, u32 count);

/// Overflow-safe total byte-count calculation for `sector_count` sectors of
/// `sector_size` bytes. Rejects zero counts/sizes and 64-bit multiplication
/// wraparound.
constexpr bool BlockCheckedTotalBytes(u32 sector_size, u64 sector_count, u64* out_total)
{
    if (out_total == nullptr || sector_size == 0 || sector_count == 0)
    {
        return false;
    }
    const u64 ss = static_cast<u64>(sector_size);
    if (sector_count > (~0ULL / ss))
    {
        return false;
    }
    *out_total = ss * sector_count;
    return true;
}

// -------------------------------------------------------------------
// Partition-view cookie encoding.
//
// The block-layer cookie of a partition view IS its (parent_handle,
// parent generation, first_lba) triple packed into the pointer value. It
// is never dereferenced, so it needs no heap storage and nothing to free:
// a failed register or a BlockDeviceUnregister cannot leak it. An op still
// in flight across unregister keeps reading the geometry it started with
// (same rule as the RAID cookie, drivers/storage/raid.cpp). The parent's
// generation (low 16 bits) makes a view whose parent re-attached refuse
// I/O instead of addressing the new disk.
//   bit 0       always 1 (a cookie is never null)
//   bits 1..6   parent block handle
//   bits 7..22  parent BlockDeviceGeneration() & 0xFFFF
//   bits 23..63 first_lba of the view on the parent (2^41 sectors = 1 PiB at 512 B)
// -------------------------------------------------------------------
inline constexpr u32 kPartitionCookieHandleBits = 6;
inline constexpr u32 kPartitionCookieGenBits = 16;
inline constexpr u32 kPartitionCookieGenShift = 1 + kPartitionCookieHandleBits;
inline constexpr u32 kPartitionCookieLbaShift = kPartitionCookieGenShift + kPartitionCookieGenBits;
inline constexpr u64 kPartitionCookieMaxFirstLba = ~0ULL >> kPartitionCookieLbaShift;
static_assert(kBlockMaxDevices <= (1u << kPartitionCookieHandleBits),
              "partition cookie handle field must cover every block handle");
static_assert(sizeof(void*) == sizeof(u64), "partition cookie packs 64 bits into the pointer");

struct PartitionCookieFields
{
    u32 parent_handle;
    u32 parent_gen16;
    u64 first_lba;
};

/// Pack a partition view's geometry. False (and *out_token untouched) on a
/// null out pointer, a parent handle outside the registry, or a first_lba
/// wider than the 41-bit field.
constexpr bool PartitionCookieEncode(u32 parent_handle, u32 parent_generation, u64 first_lba, u64* out_token)
{
    if (out_token == nullptr || parent_handle >= kBlockMaxDevices || first_lba > kPartitionCookieMaxFirstLba)
        return false;
    const u64 gen16 = static_cast<u64>(parent_generation) & ((1ULL << kPartitionCookieGenBits) - 1);
    *out_token = (first_lba << kPartitionCookieLbaShift) | (gen16 << kPartitionCookieGenShift) |
                 (static_cast<u64>(parent_handle) << 1) | 1ULL;
    return true;
}

/// Inverse of PartitionCookieEncode.
constexpr PartitionCookieFields PartitionCookieDecode(u64 token)
{
    return PartitionCookieFields{
        static_cast<u32>((token >> 1) & ((1ULL << kPartitionCookieHandleBits) - 1)),
        static_cast<u32>((token >> kPartitionCookieGenShift) & ((1ULL << kPartitionCookieGenBits) - 1)),
        token >> kPartitionCookieLbaShift};
}

/// True while the parent still has the incarnation the view was created on.
constexpr bool PartitionCookieGenMatches(const PartitionCookieFields& f, u32 parent_generation)
{
    return f.parent_gen16 == (parent_generation & ((1u << kPartitionCookieGenBits) - 1u));
}

// -------------------------------------------------------------------
// Owned-region write chokepoint (allow-list, the inverse of the
// deny-list above).
//
// The incident class behind wiki/security/Hardware-Safety.md was a
// write to a disk DuetOS does not own. Ownership is checked per-call-
// site today (Fat32VolumeIsDuetOsOwned, GptCrashDumpRegionSane); this
// chokepoint converts that into one enforced property: register the
// LBA regions DuetOS owns, and `DiskRegionIsOwned` is the single
// predicate every persistent write can be routed through. A write that
// is not FULLY contained in a registered owned region is, under the
// owned-write enforcement mode, refused at the `BlockDeviceWrite`
// boundary — so a new writer cannot reach a foreign region even if it
// skips the per-call-site adoption check.
//
// Default mode is Off (no behaviour change): the mechanism + registry
// are in place and exercised by the self-test, but flipping the default
// to Deny needs every legitimate writer (FAT32 system volume, crash-dump
// partition, the disk installer's target) to register its owned region
// first — see the Roadmap follow-up.
// -------------------------------------------------------------------

/// Register an LBA region [first_lba, first_lba+count) on `handle`
/// (or kBlockHandleInvalid for "every device") as DuetOS-owned and thus
/// writable. At most kMaxOwnedRegions at a time.
void BlockOwnedRegionAdd(u32 handle, u64 first_lba, u64 count, const char* tag);

/// Generation-checked sibling of `BlockOwnedRegionAdd`: atomically verifies
/// `handle` is still live at `expected_generation` (0 is refused) and resolves
/// any partition parent under the slot lock before adding owned regions.
bool BlockOwnedRegionAddForGeneration(u32 handle, u32 expected_generation, u64 first_lba, u64 count, const char* tag);

/// Mark the current point in the order of registrations, so a multi-step
/// writer (e.g. the disk installer) can roll back speculative ones via
/// `BlockOwnedRegionRollback` if the operation fails before commit.
u64 BlockOwnedRegionSnapshot();

/// Take back what was registered for `handle` since `snapshot`
/// (kBlockHandleInvalid: for every device). A region that an older one
/// already covered was never added, so it stays. Regions of partition views
/// go with the view when it is unregistered.
void BlockOwnedRegionRollback(u64 snapshot, u32 handle);


/// True iff [lba, lba+count) is FULLY contained in some registered
/// owned region for `handle`. The single ownership predicate the write
/// chokepoint routes through.
bool DiskRegionIsOwned(u32 handle, u64 lba, u32 count);

/// Owned-write enforcement mode (reuses the WriteGuardMode tri-state):
///   Off      — no owned-region check (default).
///   Advisory — log a write outside any owned region, let it through.
///   Deny     — refuse a write outside any owned region (return -1).
WriteGuardMode BlockOwnedWriteMode();
void BlockOwnedWriteSetMode(WriteGuardMode m);

/// How many writes the owned-write chokepoint has refused since boot.
u64 BlockOwnedWriteDenyCount();

/// Boot self-test of the owned-region predicate + the Deny-mode write
/// refusal (containment, straddle, wrong-handle, wildcard; a RAM-disk
/// allowed/denied write pair). Panics on failure; emits one
/// "[block-owned-selftest] PASS" line.
void BlockOwnedRegionSelfTest();

// ---------------------------------------------------------------
// Backends
// ---------------------------------------------------------------

/// Stand up a RAM-backed block device of `sector_count` sectors
/// of `sector_size` bytes each. Sectors are kernel-heap-backed
/// (KMalloc); the device is writable. Returns the block handle
/// on success or kBlockHandleInvalid on OOM / bad params.
///
/// Intended as the canonical test backend for the rest of the
/// storage stack. Cheap enough to stand up multiple instances
/// for unit tests of higher layers (GPT parser, FAT32) once
/// they land.
u32 RamBlockDeviceCreate(const char* name, u32 sector_size, u64 sector_count);

/// Stand up a partition view over an existing parent block
/// device. Sector I/O on the returned handle addresses LBA 0
/// .. (last_lba - first_lba); each call translates to
/// (first_lba + lba) on the parent. Writable iff the parent
/// is writable — the wrapper routes writes through without
/// caching the flag.
///
/// The view does NOT own the parent. Unregistering the parent
/// unregisters the view too (BlockDeviceUnregister), and a view whose
/// parent re-attached with a new generation refuses I/O. The cookie is
/// an encoded value (PartitionCookieEncode), not a heap object, so
/// nothing is freed on any path. `name` must outlive the registered
/// entry (static string or the GPT parser's per-disk name table).
///
/// Constraints: first_lba <= last_lba, last_lba < parent's
/// sector_count, first_lba <= kPartitionCookieMaxFirstLba. Any
/// violation returns kBlockHandleInvalid.
u32 PartitionBlockDeviceCreate(const char* name, u32 parent_handle, u64 first_lba, u64 last_lba);

/// Generation-checked unregister: atomically verifies under the slot lock that
/// `handle` is live at `expected_generation` (must be non-zero) before
/// unregistering it and any live child partition views. Returns false with zero
/// side effects if `handle` was already unregistered or recycled.
bool BlockDeviceUnregisterForGeneration(u32 handle, u32 expected_generation);

/// Generation-checked sibling of `PartitionBlockDeviceCreate`: atomically
/// validates under the slot lock that `parent_handle` is live at
/// `expected_parent_generation` (must be non-zero), registers the child
/// partition view in the same critical section, and optionally writes the
/// newly assigned child generation to `*out_child_generation` (0 on failure).
/// `read_only`: the view has no write op even when the parent has one (MBR
/// disks, which DuetOS only reads).
u32 PartitionBlockDeviceCreateForGeneration(const char* name, u32 parent_handle, u32 expected_parent_generation,
                                            u64 first_lba, u64 last_lba, u32* out_child_generation = nullptr,
                                            bool read_only = false);

#ifdef DUETOS_HOST_TEST
/// Host-test hook exposing the real partition BlockOps vtable so tests can
/// directly dispatch stale value-encoded cookies after parent reattach.
const BlockOps* BlockTestPartitionOps();
#endif

/// Init: logs "[block] layer online" and resets the registry
/// to empty. Safe to call multiple times; only the first call
/// has effect.
void BlockLayerInit();

/// Boot-time self-test: creates a 64-sector, 512-byte RAM
/// device, writes a distinctive pattern at LBA 0 and LBA 63,
/// reads them back, verifies. Prints one PASS/FAIL line to
/// COM1. Called from main.cpp right after BlockLayerInit.
void BlockLayerSelfTest();

} // namespace duetos::drivers::storage
