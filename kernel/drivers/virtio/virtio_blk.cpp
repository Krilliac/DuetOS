#include "core/boot_safety_policy.h"
#include "util/types.h"

#ifndef DUETOS_VIRTIO_BLK_PURE_ONLY
#include "drivers/storage/block.h"
#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_pci.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "arch/x86_64/traps.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#endif

/*
 * virtio-blk — block device.
 *
 * One requestq virtqueue. Each request is a three-descriptor
 * chain:
 *
 *   desc[0]  driver-write    virtio_blk_outhdr (16 B)
 *   desc[1]  device-write    data buffer (count * sector_size B)
 *   desc[2]  device-write    status byte (1 B)
 *
 * The driver presents the header (operation + LBA) and a buffer
 * (device fills on read, driver fills on write); the device
 * writes the status byte (0=OK, 1=IO_ERR, 2=UNSUPP) on
 * completion.
 *
 * Read + write share `VirtioBlkBlockRequest`; the only
 * differences are the header `type` (kBlkTypeIn vs kBlkTypeOut)
 * and the data descriptor's `kVirtqDescWrite` flag (set on read,
 * cleared on write — read is "device writes our buffer", write is
 * "device reads our buffer"). Devices that advertise
 * `VIRTIO_BLK_F_RO` register `kBlkOpsRO` (no write op), so the
 * block layer reports them read-only; VirtioBlkBlockRequest still
 * refuses a write as a second line. Capacity comes from
 * `device_cfg + 0` (8-byte u64, always 512-byte sectors); the
 * registered block size is 512 unless `VIRTIO_BLK_F_BLK_SIZE` is
 * offered (read from `device_cfg + 20`), and LBAs, counts and
 * capacity are converted to 512-byte protocol sectors at the
 * boundary (VirtioBlkLbaToSector and siblings). Detach unregisters
 * the block handle, so a re-probe always gets a fresh one.
 *
 * Completion + concurrency model:
 *
 *   - The 32-entry requestq is pre-partitioned into kBlkSlots
 *     fixed slots of kBlkDescsPerSlot contiguous descriptors
 *     (slot s owns descs 3s..3s+2; used-ring id / 3 maps a
 *     completion back to its slot). The shared 4 KiB header page
 *     is carved the same way: 64 bytes per slot (request header
 *     at +0, status byte at +16, discard-range payload at +32).
 *     Up to kBlkSlots requests are genuinely in flight at once.
 *   - `vq_lock` (IRQ-safe spinlock) guards the slot claim/release
 *     bitmap, the avail-ring publish (next_avail / avail->idx /
 *     doorbell) and used-ring pops. Descriptor + header fills run
 *     OUTSIDE the lock — the claimed slot is exclusively owned.
 *   - When the probe binds an MSI-X vector, completions are
 *     IRQ-driven: the handler drains the used ring under vq_lock,
 *     marks slots done, bumps each slot's `wake_seq` and wakes
 *     only that slot's owner. A waiter samples `wake_seq` before
 *     its last look at `done`, so an interrupt taken on another
 *     CPU before it is asleep is never lost; its small tick
 *     timeout is a backstop for a missed interrupt.
 *   - When MSI-X is unavailable (irq_vector == 0) the driver
 *     falls back to the fully-serialised polling path: `req_lock`
 *     (a sleeping Mutex, taken only in poll mode) admits one
 *     request at a time and the waiter drains the used ring
 *     itself. Poll mode loses nothing — without an IRQ there is
 *     no wakeup to parallelise around.
 *
 * Config change (virtio 1.0 §5.2.6 capacity resize): when the queue
 * MSI-X bind succeeds, MSI-X table entry 1 is bound to
 * VirtioBlkConfigIrqHandler and routed via common_cfg msix_config
 * (VirtioBindConfigMsix). The ISR re-reads `capacity` under the
 * config_generation protocol and publishes a grow/shrink through
 * BlockDeviceUpdateCapacity (IRQ-safe). GAP: polling mode (no MSI-X)
 * and devices whose MSI-X table has a single entry still miss runtime
 * resizes.
 *
 * Slow and failed requests: a waiter that passes the soft budget logs
 * once and keeps waiting, because the descriptor still points at the
 * caller's buffer. Only at the hard ceiling (or when the device vanished)
 * does the request fail, and then only after QuiesceDevice has cleared
 * bus mastering and reset the device, so no late completion can DMA into
 * a buffer the caller has already reused or freed. A quiesced device is
 * down and every request fails fast until it is re-initialised: once every
 * slot is released and a cool-down has passed, the next request resets the
 * function, renegotiates the saved features, re-programs the existing queue
 * and re-routes the MSI-X vectors (VirtioBlkTryReinit), at most
 * kBlkReinitMaxAttempts times in a row. Polling mode sleeps between polls
 * (VirtioBlkPollStepFor) instead of spinning for the whole budget.
 */

namespace duetos::drivers::virtio
{

// Completion budgets at the 100 Hz scheduler tick (FL-03).
//
// Soft budget: past it the waiter logs one "slow completion" warning and
// keeps waiting.
//   - Bare metal: 200 ticks (2 s).
//   - Emulator: 600 ticks (6 s).
// Hard ceiling: past it the request fails, and the device is quiesced first
// (bus mastering off + reset) because the descriptor still points at the
// caller's buffer and the device may DMA into it at any later time.
//   - Bare metal: 3000 ticks (30 s).
//   - Emulator: 6000 ticks (60 s). QEMU/TCG on a loaded host has been seen
//     to finish writes more than 6 s after submission (the host's pwritev
//     or the QEMU main loop stalls), so the soft budget must not fail them.
inline constexpr u64 kBlkBudgetTicks = 200u;
inline constexpr u64 kBlkEmulatorBudgetTicks = 600u;
inline constexpr u64 kBlkHardBudgetTicks = 3000u;
inline constexpr u64 kBlkEmulatorHardBudgetTicks = 6000u;

constexpr u64 VirtioBlkEffectiveBudgetTicks(bool is_emulator)
{
    return is_emulator ? kBlkEmulatorBudgetTicks : kBlkBudgetTicks;
}

constexpr u64 VirtioBlkHardBudgetTicks(bool is_emulator)
{
    return is_emulator ? kBlkEmulatorHardBudgetTicks : kBlkHardBudgetTicks;
}

// Boot self-test request count per lane: kStRounds rounds of one write plus
// one read (the read-only lanes issue half). The join budget must cover all
// of them issued back to back.
inline constexpr u32 kBlkSelfTestRequestsPerLane = 16u;

// Boot self-test join budget (DP-19d): one request may run to the hard
// ceiling, and each of the lane's remaining requests to the soft budget
// (16 sequential requests at ~7 s each on an emulator is 112 s, more than the
// old hard + fixed-slack figure), so a lane still inside slow-but-live
// requests is never declared wedged.
constexpr u64 VirtioBlkSelfTestJoinTicks(bool is_emulator)
{
    return VirtioBlkHardBudgetTicks(is_emulator) +
           (kBlkSelfTestRequestsPerLane - 1u) * VirtioBlkEffectiveBudgetTicks(is_emulator);
}

// Map a used-ring id to the request slot that owns that descriptor head.
// Heads are slot * descs_per_slot, so a valid id is a multiple of
// descs_per_slot below num_slots * descs_per_slot. Returns -1 otherwise.
constexpr i32 VirtioBlkCompletionSlotIndex(u32 id, u32 descs_per_slot, u32 num_slots)
{
    if (descs_per_slot == 0u || id % descs_per_slot != 0u)
        return -1;
    const u32 slot = id / descs_per_slot;
    return slot < num_slots ? static_cast<i32>(slot) : -1;
}

// A completion may only retire a slot that is in flight and not yet done.
constexpr bool VirtioBlkCompletionAccept(u8 in_use, u8 done)
{
    return in_use != 0u && done == 0u;
}

enum class VirtioBlkWaitAction : u8
{
    Complete,    // the slot's completion landed
    KeepWaiting, // block another chunk
    ReportSlow,  // soft budget passed: log once, then keep waiting
    FailQuiesce, // give up; quiesce the device before releasing the buffer
};

// One step of a completion wait. `device_usable` is false once the device
// vanished or another waiter started a quiesce; the request then fails at
// once, still through the quiesce step so no buffer is released while the
// device could still reach it.
constexpr VirtioBlkWaitAction VirtioBlkDecideWait(bool slot_done, bool device_usable, u64 elapsed_ticks,
                                                  bool slow_reported, bool is_emulator)
{
    if (slot_done)
        return VirtioBlkWaitAction::Complete;
    if (!device_usable || elapsed_ticks >= VirtioBlkHardBudgetTicks(is_emulator))
        return VirtioBlkWaitAction::FailQuiesce;
    if (!slow_reported && elapsed_ticks >= VirtioBlkEffectiveBudgetTicks(is_emulator))
        return VirtioBlkWaitAction::ReportSlow;
    return VirtioBlkWaitAction::KeepWaiting;
}

// Pure disk-write safety contract (`no-disk-write` / `hw-safe=1`):
// only `VIRTIO_BLK_T_IN` (0 = read) is non-mutating; writes, flushes,
// and discards must fail closed with zero queue submission when either
// the device is read-only or `duetos::core::BootNoDiskWrite()` is active.
constexpr bool VirtioBlkHdrTypeMutatesDisk(u32 hdr_type)
{
    return hdr_type != 0u;
}

constexpr bool VirtioBlkMutationAllowed(bool dev_read_only, bool boot_no_disk_write)
{
    return !dev_read_only && !boot_no_disk_write;
}

inline bool VirtioBlkAllowsDiskMutation(bool dev_read_only)
{
    return VirtioBlkMutationAllowed(dev_read_only, ::duetos::core::BootNoDiskWrite());
}

// Flush policy. VIRTIO_BLK_T_FLUSH may only be sent once VIRTIO_BLK_F_FLUSH
// (bit 9) was negotiated. A device that did not offer F_FLUSH may report a
// write complete before committing it (virtio 1.2 section 5.2.6.2), so there
// is no barrier to issue and no durability to promise: the flush reports
// Unsupported (kBlockFlushUnsupported), never a silent 0. Under
// `no-disk-write` every write was suppressed, so nothing awaits commit and 0
// is honest (matches AHCI / NVMe).
enum class VirtioBlkFlushAction : u8
{
    Fail,
    NoOpSuccess,
    Unsupported,
    Submit,
};

constexpr VirtioBlkFlushAction VirtioBlkDecideFlush(bool device_up, bool boot_no_disk_write, bool flush_negotiated)
{
    if (!device_up)
        return VirtioBlkFlushAction::Fail;
    if (boot_no_disk_write)
        return VirtioBlkFlushAction::NoOpSuccess;
    if (!flush_negotiated)
        return VirtioBlkFlushAction::Unsupported;
    return VirtioBlkFlushAction::Submit;
}

struct VirtioBlkExpiryRecoveryResult
{
    bool completed;
    bool final_sweep_ran;
    u32 drained;
};

using VirtioBlkLockedDrainFn = u32 (*)(void* ctx, u8* out_slot_done);

// Pure post-expiry completion recovery contract (FL-03): before abandoning a
// slot on deadline expiry, perform ONE final vq_lock-guarded used-ring drain
// + slot->done check so a completion that landed right as the tick counter
// rolled past budget succeeds cleanly.
inline VirtioBlkExpiryRecoveryResult VirtioBlkWaitExpiryRecovery(bool slot_done_now, bool deadline_expired,
                                                                 VirtioBlkLockedDrainFn locked_drain_fn, void* ctx)
{
    if (slot_done_now)
    {
        return VirtioBlkExpiryRecoveryResult{true, false, 0u};
    }
    if (!deadline_expired)
    {
        return VirtioBlkExpiryRecoveryResult{false, false, 0u};
    }
    u8 done_after = 0u;
    u32 drained = 0u;
    if (locked_drain_fn != nullptr)
    {
        drained = locked_drain_fn(ctx, &done_after);
    }
    return VirtioBlkExpiryRecoveryResult{done_after != 0u, true, drained};
}

// Polling-mode wait policy (DP-19c). Without an IRQ the waiter must poll the
// used ring, but it holds req_lock (a sleeping mutex) and may wait up to the
// hard budget (60 s on an emulator). It yields for the first
// kBlkPollYieldWindowNs of wall time (a healthy device answers well inside it;
// on an idle CPU a yield returns at once, so a count alone would end the phase
// in microseconds) and then sleeps kBlkPollSleepTicks between polls, so a
// stalled device costs one wakeup per tick instead of a pinned CPU.
// kBlkPollYieldMaxPolls bounds the phase when the clocksource is not running
// (MonotonicNs() == 0). The total wait stays bounded by VirtioBlkDecideWait's
// hard ceiling.
inline constexpr u64 kBlkPollYieldWindowNs = 500u * 1000u; // 500 us
inline constexpr u32 kBlkPollYieldMaxPolls = 4096u;
inline constexpr u64 kBlkPollSleepTicks = 1u;

enum class VirtioBlkPollStep : u8
{
    Yield, // give the CPU up, poll again at the next slice
    Sleep, // block kBlkPollSleepTicks, then poll again
};

constexpr VirtioBlkPollStep VirtioBlkPollStepFor(u64 elapsed_ns, u32 empty_polls)
{
    return (elapsed_ns < kBlkPollYieldWindowNs && empty_polls < kBlkPollYieldMaxPolls) ? VirtioBlkPollStep::Yield
                                                                                       : VirtioBlkPollStep::Sleep;
}

// Re-initialisation after a quiesce (DP-19b). A quiesce resets the function
// and clears bus mastering so no late DMA can reach a released buffer; the
// device then stays down until this policy allows one re-init. It waits for
// every slot to be released (an unwinding waiter still owns a descriptor),
// for a cool-down so a dead device is not hammered, and gives up after
// kBlkReinitMaxAttempts failed or re-stalled attempts in a row (the counter
// resets once a request completes OK).
inline constexpr u64 kBlkReinitCooldownTicks = 100u; // 1 s at 100 Hz
inline constexpr u32 kBlkReinitMaxAttempts = 3u;

enum class VirtioBlkReinitAction : u8
{
    NotNeeded, // detached, or the device is up
    Wait,      // quiesce still in progress, slots still owned, or cooling down
    Reinit,    // re-initialise now
    GiveUp,    // attempts exhausted (or the reset was never confirmed): stay down
};

constexpr VirtioBlkReinitAction VirtioBlkDecideReinit(bool attached, bool up, bool quiesced, u32 slots_in_use,
                                                      u64 ticks_since_quiesce, u32 attempts)
{
    if (!attached || up)
        return VirtioBlkReinitAction::NotNeeded;
    if (!quiesced)
        return VirtioBlkReinitAction::Wait;
    if (attempts >= kBlkReinitMaxAttempts)
        return VirtioBlkReinitAction::GiveUp;
    if (slots_in_use != 0u || ticks_since_quiesce < kBlkReinitCooldownTicks)
        return VirtioBlkReinitAction::Wait;
    return VirtioBlkReinitAction::Reinit;
}

// Slot admission (DP-19b): a request may own a slot only while the device is up
// and not quiesced. Checked under vq_lock together with the claim, so a request
// that passed an earlier `up` check cannot claim a slot while a re-init is
// reprogramming the rings.
constexpr bool VirtioBlkMayClaimSlot(bool up, bool quiesced)
{
    return up && !quiesced;
}

// The re-init may reprogram (zero) the queue rings only when no slot is owned;
// checked under the same vq_lock section as the reprogram. An owned slot aborts
// the re-init instead of having its ownership cleared.
constexpr bool VirtioBlkMayReprogramQueue(u32 slots_in_use)
{
    return slots_in_use == 0u;
}

// Protocol units (virtio 1.2 §5.2.4 / §5.2.6): `capacity`, the request
// header's `sector` and a discard range's `sector` / `num_sectors` always
// count 512-byte sectors, whatever VIRTIO_BLK_F_BLK_SIZE reports. blk_size
// only picks the logical block size the driver registers with the block
// layer, so every LBA, block count and capacity crosses that boundary
// through these helpers. `sector_size` is the registered block size: a
// power of two in 512..4096 (VirtioBlkProbe accepts nothing else).
inline constexpr u32 kBlkProtocolSectorBytes = 512u;

constexpr u32 VirtioBlkSectorsPerBlock(u32 sector_size)
{
    return (sector_size > kBlkProtocolSectorBytes) ? sector_size / kBlkProtocolSectorBytes : 1u;
}

// Block-layer LBA -> protocol sector. False when the product does not fit.
constexpr bool VirtioBlkLbaToSector(u64 lba, u32 sector_size, u64* out_sector)
{
    const u64 per_block = VirtioBlkSectorsPerBlock(sector_size);
    if (out_sector == nullptr || lba > ~u64{0} / per_block)
        return false;
    *out_sector = lba * per_block;
    return true;
}

// Protocol capacity -> whole logical blocks. A trailing partial block is not
// addressable, so it is dropped.
constexpr u64 VirtioBlkCapacityToBlocks(u64 capacity_sectors, u32 sector_size)
{
    return capacity_sectors / VirtioBlkSectorsPerBlock(sector_size);
}

// Discard length in blocks -> the range's u32 num_sectors. False when it
// does not fit (the caller fails the discard rather than truncate it).
constexpr bool VirtioBlkDiscardSectors(u32 block_count, u32 sector_size, u32* out_sectors)
{
    const u64 sectors = static_cast<u64>(block_count) * VirtioBlkSectorsPerBlock(sector_size);
    if (out_sectors == nullptr || sectors > 0xFFFFFFFFull)
        return false;
    *out_sectors = static_cast<u32>(sectors);
    return true;
}

// A device that offers VIRTIO_BLK_F_RO is registered without a write op, so
// BlockDeviceIsWritable reports it read-only and filesystems mount it RO
// instead of discovering it on their first failed write.
constexpr bool VirtioBlkRegisterWriteOp(bool read_only)
{
    return !read_only;
}

// Boot self-test: the sectors its write lanes use, and whether the disk is one
// made for them. Only the marker that tools/qemu/make-scratch-disk.sh puts at
// the start of sector 0 says so. A missing partition signature does not: a file
// system or an encrypted container directly on the device has none either.
inline constexpr char kStScratchMarker[] = "DUETOS-SCRATCH-DISK-V1";
inline constexpr u32 kStLanes = 3;
inline constexpr u64 kStLbaBase = 1024;
inline constexpr u64 kStLaneStride = 16;

constexpr bool VirtioBlkSelfTestMayWrite(const u8* sector0, u32 sector_size, u64 sector_count)
{
    if (sector_size < 512 || sector_count < kStLbaBase + kStLanes * kStLaneStride + 1)
        return false;
    for (u32 i = 0; i < sizeof(kStScratchMarker); ++i)
    {
        if (sector0[i] != static_cast<u8>(kStScratchMarker[i]))
            return false;
    }
    // Partitioned later, with the marker left behind: somebody's data.
    return !(sector0[510] == 0x55 && sector0[511] == 0xAA);
}

#ifndef DUETOS_VIRTIO_BLK_PURE_ONLY

// VIRTIO_BLK_F_* — driver opts into a small set. SEG_MAX +
// BLK_SIZE + RO are the ones the read/write path uses.
inline constexpr u64 kBlkFeatureSegMax = 1ULL << 2;
inline constexpr u64 kBlkFeatureGeometry = 1ULL << 4;
inline constexpr u64 kBlkFeatureRo = 1ULL << 5;
inline constexpr u64 kBlkFeatureBlkSize = 1ULL << 6;
// VIRTIO_BLK_F_FLUSH (bit 9): device accepts VIRTIO_BLK_T_FLUSH. Without it
// writes have no durability barrier (see VirtioBlkDecideFlush).
inline constexpr u64 kBlkFeatureFlush = 1ULL << 9;
// VIRTIO_BLK_F_DISCARD (bit 13) — host accepts deallocate hints.
// virtio 1.2 §5.2.5. Required for the SSD-style "unlink == TRIM"
// path; QEMU's qcow2/raw backends both honour it on host SSDs.
inline constexpr u64 kBlkFeatureDiscard = 1ULL << 13;

namespace
{

// virtio_blk_outhdr layout (virtio 1.0 §5.2.6). 16 bytes.
constexpr u32 kBlkTypeIn = 0;       // read from device
constexpr u32 kBlkTypeOut = 1;      // write to device
constexpr u32 kBlkTypeFlush = 4;    // commit any in-flight writes
constexpr u32 kBlkTypeDiscard = 11; // virtio 1.2 §5.2.6 — deallocate ranges
constexpr u8 kBlkStatusOk = 0;

// One virtio_blk_discard_write_zeroes range, 16 bytes per spec.
// We issue one range per call, matching the NVMe/AHCI drivers'
// v0 patterns — coalescing waits for a workload showing the
// per-command overhead matters.
struct BlkDiscardRange
{
    u64 sector; // first 512-byte protocol sector (VirtioBlkLbaToSector)
    u32 num_sectors;
    u32 flags; // bit 0 = unmap, bit 1 = write-zeroes (we leave both clear)
};
static_assert(sizeof(BlkDiscardRange) == 16, "virtio-blk discard range descriptor must be 16 bytes");

struct BlkReqHdr
{
    u32 type;
    u32 reserved;
    u64 sector;
};

// Request-slot geometry. Every request shape (read/write, flush,
// discard) fits in 3 descriptors, so the 32-entry queue is
// pre-partitioned into 10 slots of 3 contiguous descriptors each
// (descs 30/31 unused). The shared 4 KiB header page is carved
// into 64-byte regions, one per slot.
constexpr u32 kBlkSlots = 10;
constexpr u32 kBlkDescsPerSlot = 3;
constexpr u32 kBlkSlotStride = 64;
constexpr u32 kBlkSlotStatusOff = 16;
constexpr u32 kBlkSlotDiscardOff = 32;
static_assert(kBlkSlots * kBlkDescsPerSlot <= kVirtqDefaultSize, "slot partition must fit the queue");
static_assert(kBlkSlots * kBlkSlotStride <= 4096, "slot scratch regions must fit one page");

// Per-block chunk while waiting: how long a waiter sleeps before it
// sweeps the used ring itself (missed interrupt) and re-checks that the
// device is still there.
constexpr u64 kBlkWaitChunkTicks = 2;

// One in-flight request slot. `in_use` is guarded by vq_lock; `done`
// is written by the ISR (under vq_lock) and read lock-free by the
// waiter. `wake_seq` is bumped (atomic) after `done` is set, or after a
// quiesce took the device down, and always before `wait` is woken. A wake
// may reach the slot's next owner if the slot was reused meanwhile; the
// owner re-checks `done`, so that is only a spurious wake.
struct ReqSlot
{
    volatile u8 done;
    u8 in_use;
    u8 _pad[6];
    u64 wake_seq;
    duetos::sched::WaitQueue wait;
};

struct DeviceState
{
    bool attached;
    bool up;
    bool read_only;
    bool discard;
    bool flush;           // VIRTIO_BLK_F_FLUSH negotiated
    u8 irq_vector;        // bound MSI-X IDT vector; 0 = polling mode
    u8 num_slots;         // usable slots: min(kBlkSlots, queue_size / 3)
    bool irq_path_logged; // one-shot "irq-completion path active" sentinel
    u8 config_vector;     // bound config-change MSI-X IDT vector; 0 = none
    // QuiesceDevice state (atomics): `quiesce_started` elects the one
    // caller that parks the device; `quiesced` is published once bus
    // mastering is off and the reset completed, i.e. once no in-flight
    // descriptor can reach memory any more.
    bool quiesce_started;
    bool quiesced;
    // Re-init state (DP-19b). `features` is the negotiated feature set to
    // renegotiate; `quiesce_tick` is when the quiesce completed;
    // `reinit_attempts` counts consecutive re-inits (reset by an OK request);
    // `reinit_busy` is a try-lock shared by re-init and detach so neither
    // reprograms a queue the other is tearing down.
    u64 features;
    u64 quiesce_tick;
    u32 reinit_attempts;
    u32 reinit_busy;
    bool giveup_logged; // one-shot "re-init attempts exhausted" WARN
    // Sticky: a reset was never confirmed, so the device may still own a
    // descriptor. Only VirtioBlkProbe clears it; no OK completion can.
    bool reset_unconfirmed;

    VirtioPciLayout layout;
    VirtioQueue q;

    // Slot scratch backing — one 4 KiB page carved into 64-byte
    // per-slot regions (header at +0, status at +16, discard range
    // at +32). Single page because descriptor phys-addresses can
    // point at arbitrary offsets within a frame.
    mm::PhysAddr hdr_phys;
    u8* hdr_virt;

    u32 sector_size;
    u32 block_handle; // BlockDeviceRegister handle (self-test lookup)
    u64 sector_count;

    // Completions consumed inside the ISR since boot. Diagnostic +
    // self-test evidence that the IRQ path is genuinely live.
    u64 irq_completions;
    // Completions a waiter's own used-ring sweep found, i.e. after its chunk
    // timeout with no interrupt (IRQ mode), or by polling (poll mode). 0 on a
    // healthy interrupt path.
    u64 chunk_recoveries;
    // Config-change interrupts seen / capacity resizes published to the
    // block layer (relaxed atomics, written by the config ISR).
    u64 config_changes;
    u64 capacity_updates;

    ReqSlot slots[kBlkSlots];

    // Guards: slot claim/release, avail publish (next_avail /
    // avail->idx / doorbell), used-ring pops. IRQ-safe — the MSI-X
    // handler takes it; task-side holders run with IRQs off for
    // the (short) critical section.
    sync::SpinLock vq_lock;

    duetos::sched::WaitQueue cq_wait;        // `quiesced` published -> QuiesceDevice waiters
    duetos::sched::WaitQueue slot_free_wait; // slot release -> claim waiters
    // Bumped (atomic) before slot_free_wait is woken, so a claimer never
    // sleeps through a release that raced its scan.
    u64 slot_free_seq;

    // Poll-mode only (irq_vector == 0): admits one request at a
    // time, preserving the fully-serialised stage-1 behaviour.
    // The IRQ-mode data path never takes it.
    duetos::sched::Mutex req_lock;
};

constinit DeviceState g_blk = {};

// --- IRQ-driven completion + multi-in-flight slot machinery -----------------

// Drain any completed entries from the virtqueue's used ring while caller
// holds `dev->vq_lock` and mark their slots done. Bit s of `*done_slots` is set
// for every slot this call completed; pass it to WakeSlotOwners after the lock
// is dropped.
u32 DrainUsedRingLocked(DeviceState* dev, bool from_irq, u32* done_slots)
{
    u32 drained = 0;
    u32 id = 0;
    u32 used_len = 0;
    while (VirtioQueueTryPop(&dev->q, &id, &used_len))
    {
        const i32 slot = VirtioBlkCompletionSlotIndex(id, kBlkDescsPerSlot, dev->num_slots);
        if (slot >= 0 && static_cast<u32>(slot) < kBlkSlots &&
            VirtioBlkCompletionAccept(dev->slots[slot].in_use, dev->slots[slot].done))
        {
            __atomic_store_n(&dev->slots[slot].done, 1u, __ATOMIC_RELEASE);
            *done_slots |= 1u << slot;
        }
        if (from_irq)
            ++dev->irq_completions;
        else
            ++dev->chunk_recoveries;
        ++drained;
    }
    return drained;
}

// Publish the state change each slot in `slot_mask` waits for (sequence first,
// then the wake; see WaitQueueBlockIfSequenceUnchangedTimeout). Any context;
// caller must not hold vq_lock.
void WakeSlotOwners(DeviceState* dev, u32 slot_mask)
{
    for (u32 s = 0; s < kBlkSlots; ++s)
    {
        if ((slot_mask & (1u << s)) == 0u)
            continue;
        __atomic_fetch_add(&dev->slots[s].wake_seq, 1u, __ATOMIC_SEQ_CST);
        duetos::sched::WaitQueueWakeAll(&dev->slots[s].wait);
    }
}

// Acquire `vq_lock`, drain completed entries via `DrainUsedRingLocked`, and
// wake the owners of the completed slots outside the spinlock. Called both from
// the MSI-X ISR (`from_irq=true`, which bumps `irq_completions`) and from
// `WaitForSlot` after a chunk timeout (`from_irq=false`, which self-heals if an
// MSI-X edge was missed) or a poll.
u32 DrainCompletedSlots(DeviceState* dev, bool from_irq)
{
    u32 drained = 0;
    u32 done_slots = 0;
    {
        auto flags = sync::SpinLockAcquire(dev->vq_lock);
        drained = DrainUsedRingLocked(dev, from_irq, &done_slots);
        sync::SpinLockRelease(dev->vq_lock, flags);
    }
    WakeSlotOwners(dev, done_slots);
    return drained;
}

// MSI-X handler. IRQ context: the dispatcher performs the EOI —
// this handler must not, and it must not log (serial under an IRQ
// is how soft-lockups start; the waiter side owns the one-shot
// "irq path active" sentinel). Work is bounded: at most num_slots
// used-ring entries can ever be outstanding.
void VirtioBlkIrqHandler()
{
    (void)DrainCompletedSlots(&g_blk, /*from_irq=*/true);
}

// Config-change MSI-X handler (virtio 1.0 §5.2.6). IRQ context, same
// rules as VirtioBlkIrqHandler (no EOI, no logging). Work: a bounded
// generation-checked MMIO re-read of `capacity` plus the IRQ-safe block
// registry update. A device that has not finished registering
// (block_handle still invalid) or is being detached is ignored.
void VirtioBlkConfigIrqHandler()
{
    if (!__atomic_load_n(&g_blk.up, __ATOMIC_ACQUIRE))
        return;
    __atomic_fetch_add(&g_blk.config_changes, 1u, __ATOMIC_RELAXED);
    const u32 handle = __atomic_load_n(&g_blk.block_handle, __ATOMIC_ACQUIRE);
    if (handle == duetos::drivers::storage::kBlockHandleInvalid)
        return;
    u64 reread = 0;
    if (!VirtioReadDeviceCfg64(&g_blk.layout, /*offset=*/0u, &reread) || reread == ~u64{0})
        return;
    // `capacity` counts 512-byte sectors; the block layer counts blocks.
    const u64 blocks = VirtioBlkCapacityToBlocks(reread, g_blk.sector_size);
    const u64 registered = __atomic_load_n(&g_blk.sector_count, __ATOMIC_ACQUIRE);
    const auto change = virtio_irq_contract::EvaluateCapacityChange(registered, blocks);
    if (change != virtio_irq_contract::CapacityChange::Grew && change != virtio_irq_contract::CapacityChange::Shrank)
        return;
    if (duetos::drivers::storage::BlockDeviceUpdateCapacity(handle, blocks))
    {
        __atomic_store_n(&g_blk.sector_count, blocks, __ATOMIC_RELEASE);
        __atomic_fetch_add(&g_blk.capacity_updates, 1u, __ATOMIC_RELAXED);
    }
}

// Claim a free request slot, blocking (bounded) when all are in
// flight. Returns the slot index, or -1 on timeout or once the device
// is down. The bound is the hard ceiling: a busy slot frees only when its
// request completes, which may legitimately take that long.
i32 ClaimSlot(DeviceState* dev)
{
    const u64 budget_ticks = VirtioBlkHardBudgetTicks(duetos::arch::IsEmulator());
    const u64 deadline = duetos::arch::TimerTicks() + budget_ticks;
    for (;;)
    {
        // Sampled before the scan: a release after this point changes it.
        const u64 observed_seq = __atomic_load_n(&dev->slot_free_seq, __ATOMIC_ACQUIRE);
        {
            auto flags = sync::SpinLockAcquire(dev->vq_lock);
            if (!VirtioBlkMayClaimSlot(__atomic_load_n(&dev->up, __ATOMIC_ACQUIRE),
                                       __atomic_load_n(&dev->quiesced, __ATOMIC_ACQUIRE)))
            {
                sync::SpinLockRelease(dev->vq_lock, flags);
                return -1;
            }
            for (u32 s = 0; s < dev->num_slots; ++s)
            {
                ReqSlot& sl = dev->slots[s];
                if (sl.in_use == 0)
                {
                    sl.in_use = 1;
                    __atomic_store_n(&sl.done, 0u, __ATOMIC_RELEASE);
                    sync::SpinLockRelease(dev->vq_lock, flags);
                    return static_cast<i32>(s);
                }
            }
            sync::SpinLockRelease(dev->vq_lock, flags);
        }
        if (duetos::arch::TimerTicks() >= deadline || !__atomic_load_n(&dev->up, __ATOMIC_ACQUIRE))
            return -1;
        // Every slot busy: park until a release (or a quiesce).
        (void)duetos::sched::WaitQueueBlockIfSequenceUnchangedTimeout(&dev->slot_free_wait, &dev->slot_free_seq,
                                                                      observed_seq, kBlkWaitChunkTicks);
    }
}

// Release a slot once its completion was consumed, or once the device
// was quiesced (the reset retired every descriptor, so the slot's
// scratch region is no longer a DMA target).
void ReleaseSlot(DeviceState* dev, u32 slot)
{
    {
        auto flags = sync::SpinLockAcquire(dev->vq_lock);
        dev->slots[slot].in_use = 0;
        sync::SpinLockRelease(dev->vq_lock, flags);
    }
    __atomic_fetch_add(&dev->slot_free_seq, 1u, __ATOMIC_SEQ_CST);
    duetos::sched::WaitQueueWakeOne(&dev->slot_free_wait);
}

// Clear bus mastering and reset the function like VirtioPciParkUnclaimed, but
// keep its DMA identity (DP-20): the parked copy carries no DmaDevice, so the
// domain, with the ring pages, the slot scratch page and the block layer's
// bounce buffer still mapped in it, survives for VirtioBlkTryReinit, whose
// re-probe re-attaches the same slot (mm::DmaDeviceAttach is idempotent per
// BDF). Only VirtioBlkDetach releases the identity. Returns the reset ack.
bool ParkKeepingDmaDomain(const VirtioPciLayout& layout)
{
    VirtioPciLayout parked = layout;
    parked.dma_device = nullptr;
    return VirtioPciParkUnclaimed(&parked);
}

// Stop the device from touching memory before a failed request hands its
// buffer back: clear PCI bus mastering, reset the function
// (ParkKeepingDmaDomain), mark the device down, and wake every waiter.
// The first caller does the work. A later caller that is about to release
// a request buffer passes `wait_for_quiesced` and blocks until `quiesced`
// is published: returning earlier would hand back a buffer the device can
// still reach. That wait makes `wait_for_quiesced=true` task context only;
// VirtioBlkDetach instead returns Busy while a quiesce is in flight and
// only enters with `wait_for_quiesced=false` once idle or already quiesced.
// Idempotent.
void QuiesceDevice(DeviceState* dev, bool wait_for_quiesced)
{
    if (!__atomic_exchange_n(&dev->quiesce_started, true, __ATOMIC_ACQ_REL))
    {
        __atomic_store_n(&dev->up, false, __ATOMIC_RELEASE);
        // An unconfirmed reset means the device may still own a descriptor:
        // never re-initialise it (the policy gives up at max attempts).
        if (!ParkKeepingDmaDomain(dev->layout))
            __atomic_store_n(&dev->reset_unconfirmed, true, __ATOMIC_RELEASE);
        __atomic_store_n(&dev->quiesce_tick, duetos::arch::TimerTicks(), __ATOMIC_RELEASE);
        __atomic_store_n(&dev->quiesced, true, __ATOMIC_RELEASE);
        KLOG_WARN("drivers/virtio/blk", "device quiesced after a failed request; virtio-blk is down until re-init");
        duetos::sched::WaitQueueWakeAll(&dev->cq_wait);
        WakeSlotOwners(dev, (1u << kBlkSlots) - 1u);
        __atomic_fetch_add(&dev->slot_free_seq, 1u, __ATOMIC_SEQ_CST);
        duetos::sched::WaitQueueWakeAll(&dev->slot_free_wait);
        return;
    }
    while (wait_for_quiesced && !__atomic_load_n(&dev->quiesced, __ATOMIC_ACQUIRE))
        (void)duetos::sched::WaitQueueBlockTimeout(&dev->cq_wait, kBlkWaitChunkTicks);
}

struct FinalSweepCtx
{
    DeviceState* dev;
    u32 slot;
};

u32 FinalSweepLockedDrain(void* raw_ctx, u8* out_slot_done)
{
    auto* ctx = static_cast<FinalSweepCtx*>(raw_ctx);
    u32 drained = 0;
    u32 done_slots = 0;
    u8 done = 0;
    {
        auto flags = sync::SpinLockAcquire(ctx->dev->vq_lock);
        drained = DrainUsedRingLocked(ctx->dev, /*from_irq=*/false, &done_slots);
        done = __atomic_load_n(&ctx->dev->slots[ctx->slot].done, __ATOMIC_ACQUIRE);
        sync::SpinLockRelease(ctx->dev->vq_lock, flags);
    }
    WakeSlotOwners(ctx->dev, done_slots);
    if (out_slot_done != nullptr)
        *out_slot_done = done;
    return drained;
}

// Shared completion wait — the one helper behind read/write/flush/
// discard, modeled on nvme.cpp's SubmitAndWait tail. IRQ mode
// blocks on the slot's own queue (the ISR marks the slot done and wakes
// its owner) and self-heals on a chunk timeout by sweeping the used ring
// under vq_lock if an MSI-X edge was missed; polling mode drains the used
// ring inline, yielding then sleeping between polls. The device-present
// check is an MMIO read (a VM exit under a hypervisor), so it runs only
// after a sleep that timed out, never on the way to a normal completion.
// Returns true once `slots[slot].done` is set. Past the soft budget it
// logs once and keeps waiting (see
// VirtioBlkDecideWait). Returns false only when the request failed: hard
// ceiling, device vanished, or device already quiesced by another waiter.
// On false the caller must QuiesceDevice before releasing the buffer.
bool WaitForSlot(DeviceState* dev, u32 slot, u32 hdr_type)
{
    const bool is_emulator = duetos::arch::IsEmulator();
    const u64 start = duetos::arch::TimerTicks();
    bool slow_reported = false;
    bool check_present = false;
    u32 empty_polls = 0;
    const u64 poll_start_ns = duetos::time::MonotonicNs();
    for (;;)
    {
        // Sampled before `done` / `up`: any later completion or quiesce
        // changes it, so the block below cannot sleep through one.
        const u64 observed_seq = __atomic_load_n(&dev->slots[slot].wake_seq, __ATOMIC_ACQUIRE);
        const bool done_now = (__atomic_load_n(&dev->slots[slot].done, __ATOMIC_ACQUIRE) != 0);
        bool usable = __atomic_load_n(&dev->up, __ATOMIC_ACQUIRE);
        // A queue the device faulted (forged used ring, S13) never completes
        // anything again: fail fast through the quiesce instead of waiting out
        // the hard budget.
        if (!done_now && usable && __atomic_load_n(&dev->q.faulted, __ATOMIC_ACQUIRE))
        {
            KLOG_WARN("drivers/virtio/blk", "used ring violated the virtqueue contract; failing request");
            usable = false;
        }
        if (!done_now && usable && check_present && VirtioPciDeviceGone(&dev->layout))
        {
            KLOG_WARN("drivers/virtio/blk", "device vanished during I/O wait; failing fast");
            usable = false;
        }
        check_present = false;
        const u64 elapsed = duetos::arch::TimerTicks() - start;
        const VirtioBlkWaitAction action = VirtioBlkDecideWait(done_now, usable, elapsed, slow_reported, is_emulator);
        if (action == VirtioBlkWaitAction::FailQuiesce && !usable)
            return false;
        if (action == VirtioBlkWaitAction::ReportSlow)
        {
            slow_reported = true;
            KLOG_WARN_2V("drivers/virtio/blk", "request past soft budget; still waiting", "type",
                         static_cast<u64>(hdr_type), "slot", static_cast<u64>(slot));
        }
        // The hard ceiling is the chunk-wake deadline: before failing, one
        // last vq_lock-guarded sweep in case the completion landed as the
        // tick counter rolled over.
        const bool hard_expired = (action == VirtioBlkWaitAction::FailQuiesce);
        const auto chunk = virtio_irq_contract::EvaluateChunkWake(done_now, hard_expired);
        if (chunk == virtio_irq_contract::ChunkWakeAction::Complete)
            return true;
        if (chunk == virtio_irq_contract::ChunkWakeAction::FinalSweepBeforeTimeout)
        {
            FinalSweepCtx sweep_ctx{dev, slot};
            const VirtioBlkExpiryRecoveryResult recovery =
                VirtioBlkWaitExpiryRecovery(done_now, hard_expired, &FinalSweepLockedDrain, &sweep_ctx);
            return recovery.completed;
        }
        if (dev->irq_vector != 0)
        {
            if (duetos::sched::WaitQueueBlockIfSequenceUnchangedTimeout(
                    &dev->slots[slot].wait, &dev->slots[slot].wake_seq, observed_seq, kBlkWaitChunkTicks) ==
                duetos::sched::WaitQueueBlockResult::TimedOut)
            {
                (void)DrainCompletedSlots(dev, /*from_irq=*/false);
                check_present = true;
            }
        }
        else
        {
            (void)DrainCompletedSlots(dev, /*from_irq=*/false);
            if (__atomic_load_n(&dev->slots[slot].done, __ATOMIC_ACQUIRE) == 0)
            {
                // DP-19c: yield, then sleep; never spin for the whole budget.
                if (VirtioBlkPollStepFor(duetos::time::MonotonicNs() - poll_start_ns, empty_polls) ==
                    VirtioBlkPollStep::Yield)
                {
                    ++empty_polls;
                    duetos::sched::SchedYield();
                }
                else
                {
                    (void)duetos::sched::WaitQueueBlockIfSequenceUnchangedTimeout(
                        &dev->slots[slot].wait, &dev->slots[slot].wake_seq, observed_seq, kBlkPollSleepTicks);
                    check_present = true;
                }
            }
        }
    }
}

// One request, fully described. The middle descriptor is the data
// buffer for read/write, the range payload for discard, or absent
// (mid_len == 0) for flush.
// Every sector field is already in 512-byte protocol units.
struct BlkSubmit
{
    u32 hdr_type;
    u64 sector;
    u64 mid_phys;
    u32 mid_len;
    bool mid_device_writes; // kVirtqDescWrite on the middle descriptor
    bool is_discard;        // payload synthesised into the slot region
    u64 discard_sector;
    u32 discard_sectors;
};

// Claim a slot, build its descriptor chain, publish, wait, and
// release. Returns 0 on an OK status byte, -1 on timeout / non-OK.
i32 VirtioBlkSubmitAndWait(DeviceState* dev, const BlkSubmit& sub)
{
    if (VirtioBlkHdrTypeMutatesDisk(sub.hdr_type) && ::duetos::core::BootNoDiskWrite())
        return -1;

    const bool poll_mode = (dev->irq_vector == 0);
    if (poll_mode)
        duetos::sched::MutexLock(&dev->req_lock);

    const i32 slot_i = ClaimSlot(dev);
    if (slot_i < 0)
    {
        if (poll_mode)
            duetos::sched::MutexUnlock(&dev->req_lock);
        KLOG_WARN_V("drivers/virtio/blk", "no free request slot within budget; type", static_cast<u64>(sub.hdr_type));
        return -1;
    }
    const u32 slot = static_cast<u32>(slot_i);

    // Fill the slot's scratch region + descriptor triple OUTSIDE
    // vq_lock — the claim gives exclusive ownership of both.
    u8* base = dev->hdr_virt + slot * kBlkSlotStride;
    const mm::PhysAddr base_phys = dev->hdr_phys + slot * kBlkSlotStride;
    auto* hdr = reinterpret_cast<BlkReqHdr*>(base);
    hdr->type = sub.hdr_type;
    hdr->reserved = 0;
    hdr->sector = sub.sector;
    // Status is reset to a sentinel the device must overwrite —
    // 0xFF, well outside the legal {OK, IO_ERR, UNSUPP} range.
    volatile u8* status = base + kBlkSlotStatusOff;
    *status = 0xFF;

    u64 mid_phys = sub.mid_phys;
    u32 mid_len = sub.mid_len;
    if (sub.is_discard)
    {
        auto* range = reinterpret_cast<BlkDiscardRange*>(base + kBlkSlotDiscardOff);
        range->sector = sub.discard_sector;
        range->num_sectors = sub.discard_sectors;
        range->flags = 0;
        mid_phys = base_phys + kBlkSlotDiscardOff;
        mid_len = sizeof(BlkDiscardRange);
    }

    VirtqDesc* d = const_cast<VirtqDesc*>(dev->q.desc);
    const u16 head = static_cast<u16>(slot * kBlkDescsPerSlot);
    u16 di = head;
    // Chain head — request header, driver-write.
    d[di].addr = base_phys;
    d[di].len = 16;
    d[di].flags = kVirtqDescNext;
    d[di].next = static_cast<u16>(di + 1);
    if (mid_len != 0)
    {
        ++di;
        d[di].addr = mid_phys;
        d[di].len = mid_len;
        d[di].flags = static_cast<u16>(kVirtqDescNext | (sub.mid_device_writes ? kVirtqDescWrite : 0));
        d[di].next = static_cast<u16>(di + 1);
    }
    // Status — device-write, 1 byte.
    ++di;
    d[di].addr = base_phys + kBlkSlotStatusOff;
    d[di].len = 1;
    d[di].flags = kVirtqDescWrite;
    d[di].next = 0;

    // Publish under vq_lock — serialises next_avail / avail->idx /
    // the notify doorbell across concurrent submitters.
    // Full sequential-consistency fence ensures all descriptor and scratch
    // header writes are visible before ringing the queue doorbell (FL-03).
    {
        auto flags = sync::SpinLockAcquire(dev->vq_lock);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        VirtioQueuePublish(&dev->layout, &dev->q, head);
        sync::SpinLockRelease(dev->vq_lock, flags);
    }

    const bool completed = WaitForSlot(dev, slot, sub.hdr_type);
    i32 rc = -1;
    if (completed)
    {
        const u8 st = *status;
        if (st == kBlkStatusOk)
        {
            rc = 0;
            if (__atomic_load_n(&dev->reinit_attempts, __ATOMIC_RELAXED) != 0u)
                __atomic_store_n(&dev->reinit_attempts, 0u, __ATOMIC_RELAXED);
        }
        else
            KLOG_WARN_2V("drivers/virtio/blk", "request completed non-OK", "status", static_cast<u64>(st), "type",
                         static_cast<u64>(sub.hdr_type));
        if (!poll_mode && !__atomic_exchange_n(&dev->irq_path_logged, true, __ATOMIC_ACQ_REL))
        {
            KLOG_INFO_V("drivers/virtio/blk", "irq-completion path active; vector", static_cast<u64>(dev->irq_vector));
        }
    }
    else
    {
        KLOG_WARN_2V("drivers/virtio/blk", "request failed; quiescing device", "type", static_cast<u64>(sub.hdr_type),
                     "slot", static_cast<u64>(slot));
        // The data descriptor still names the caller's buffer. Stop the
        // device before returning it, so a late completion cannot DMA
        // into memory the caller reuses or frees.
        // GAP: when that stop is unconfirmed (the sticky latch is set) the
        // caller's buffer is still handed back, since the driver cannot own
        // it past the return; behind an isolating IOMMU the device reaches
        // only memory mapped in its domain. Re-init and detach then keep the
        // rings, scratch page and vectors - revisit with a per-request bounce
        // the driver can retain.
        QuiesceDevice(dev, /*wait_for_quiesced=*/true);
    }

    ReleaseSlot(dev, slot);
    if (poll_mode)
        duetos::sched::MutexUnlock(&dev->req_lock);
    return rc;
}

// virtio 1.0 sec 2.1 DEVICE_NEEDS_RESET.
inline constexpr u8 kBlkStatusNeedsReset = 0x40;
// common_cfg device_status offset (virtio 1.0 sec 4.1.4.3).
inline constexpr u64 kBlkCcDeviceStatus = 0x14;

// Read the status byte back after DRIVER_OK: the device must have latched
// DRIVER_OK and must not report FAILED or NEEDS_RESET.
bool VirtioBlkDriverOkLatched(const VirtioPciLayout* layout)
{
    if (layout->common_cfg == nullptr)
        return false;
    const u8 st = *reinterpret_cast<volatile u8*>(layout->common_cfg + kBlkCcDeviceStatus);
    return (st & kStatusDriverOk) != 0u && (st & (kStatusFailed | kBlkStatusNeedsReset)) == 0u;
}

// Bring a quiesced device back (DP-19b). Task context only (the reset
// handshake spins on MMIO for a bounded count). Returns true
// once the device is up. Steps: elect one re-initialiser (`reinit_busy`),
// re-probe the function (re-enables memory decode + bus mastering, resets,
// ACK|DRIVER), renegotiate the saved features, re-program the existing queue
// rings (zeroed, indices restarted) and re-route the MSI-X vectors the reset
// cleared, set DRIVER_OK, then publish `up`. Any failed step parks the
// function again and restarts the cool-down. Never runs while a slot is
// still owned: an unwinding waiter's descriptor must stay retired.
bool VirtioBlkTryReinit(DeviceState* dev)
{
    if (__atomic_load_n(&dev->up, __ATOMIC_ACQUIRE))
        return true;
    u32 in_use = 0;
    {
        auto flags = sync::SpinLockAcquire(dev->vq_lock);
        for (u32 s = 0; s < dev->num_slots && s < kBlkSlots; ++s)
            in_use += (dev->slots[s].in_use != 0u) ? 1u : 0u;
        sync::SpinLockRelease(dev->vq_lock, flags);
    }
    // Named locals, read in order: argument evaluation order is unspecified,
    // and quiesce_tick must not be read after the tick it is subtracted from.
    const bool attached_now = __atomic_load_n(&dev->attached, __ATOMIC_ACQUIRE);
    const bool quiesced_now = __atomic_load_n(&dev->quiesced, __ATOMIC_ACQUIRE);
    const u64 quiesce_tick_now = __atomic_load_n(&dev->quiesce_tick, __ATOMIC_ACQUIRE);
    const u32 attempts_now = __atomic_load_n(&dev->reinit_attempts, __ATOMIC_ACQUIRE);
    const u64 ticks_now = duetos::arch::TimerTicks();
    const u64 since_quiesce = ticks_now >= quiesce_tick_now ? ticks_now - quiesce_tick_now : 0u;
    // An unconfirmed reset is final: the rings at these physical pages must
    // never be zeroed and reused under a device that may still own them.
    const u32 attempts_eff =
        __atomic_load_n(&dev->reset_unconfirmed, __ATOMIC_ACQUIRE) ? kBlkReinitMaxAttempts : attempts_now;
    const VirtioBlkReinitAction action =
        VirtioBlkDecideReinit(attached_now, /*up=*/false, quiesced_now, in_use, since_quiesce, attempts_eff);
    if (action == VirtioBlkReinitAction::GiveUp)
    {
        if (!__atomic_exchange_n(&dev->giveup_logged, true, __ATOMIC_ACQ_REL))
            KLOG_WARN("drivers/virtio/blk", "re-init attempts exhausted; device stays down until detach + re-probe");
        return false;
    }
    if (action != VirtioBlkReinitAction::Reinit)
        return false;
    // Another task is re-initialising (or detaching): the device is about to
    // come back, or go away. Fail this request rather than block on it.
    if (__atomic_exchange_n(&dev->reinit_busy, 1u, __ATOMIC_ACQ_REL) != 0u)
        return false;

    bool ok = false;
    // Re-check under the try-lock: a detach or another re-init may have won.
    if (__atomic_load_n(&dev->attached, __ATOMIC_ACQUIRE) && !__atomic_load_n(&dev->up, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&dev->quiesced, __ATOMIC_ACQUIRE))
    {
        __atomic_fetch_add(&dev->reinit_attempts, 1u, __ATOMIC_ACQ_REL);
        VirtioPciLayout layout = VirtioPciProbe(dev->layout.addr);
        // dev->layout is read without vq_lock (WaitForSlot, the request
        // entry, QuiesceDevice), so the re-init never rewrites it: the
        // re-probe must land on the same register mappings (MapCapRegion
        // caches them per BAR), and a function whose BARs moved stays down.
        // It must also land on the same DMA identity (DP-20): the rings and
        // scratch pages are mapped only in that domain.
        const bool same_mapping = layout.common_cfg == dev->layout.common_cfg && layout.notify == dev->layout.notify &&
                                  layout.isr == dev->layout.isr && layout.device_cfg == dev->layout.device_cfg &&
                                  layout.notify_off_multiplier == dev->layout.notify_off_multiplier &&
                                  layout.dma_device == dev->layout.dma_device;
        const bool features_offered =
            layout.present && same_mapping &&
            (((static_cast<u64>(layout.device_features_hi) << 32) | static_cast<u64>(layout.device_features_lo)) &
             dev->features) == dev->features;
        // The re-probe's own reset must be confirmed too (status reads 0).
        if (features_offered && layout.device_status_after_reset == 0u && VirtioNegotiate(&layout, dev->features))
        {
            bool queue_ok = false;
            {
                auto flags = sync::SpinLockAcquire(dev->vq_lock);
                // Re-count under the lock that guards the reprogram: a slot
                // claimed since the policy check must abort the re-init, never
                // have its ownership cleared. ClaimSlot refuses while !up, so
                // only a slot claimed before the quiesce can be owned here.
                u32 owned = 0;
                for (u32 s = 0; s < dev->num_slots && s < kBlkSlots; ++s)
                    owned += (dev->slots[s].in_use != 0u) ? 1u : 0u;
                if (VirtioBlkMayReprogramQueue(owned))
                {
                    queue_ok = VirtioQueueReprogram(&layout, &dev->q);
                    for (u32 s = 0; s < kBlkSlots; ++s)
                        __atomic_store_n(&dev->slots[s].done, 0u, __ATOMIC_RELEASE);
                }
                else
                {
                    // Not a device failure: give the attempt back.
                    __atomic_fetch_sub(&dev->reinit_attempts, 1u, __ATOMIC_ACQ_REL);
                }
                sync::SpinLockRelease(dev->vq_lock, flags);
            }
            // GAP: a refused MSI-X vector counts as a re-init failure, whereas the
            // original probe degrades to polling - revisit with the QMP repro.
            if (queue_ok && dev->irq_vector != 0u)
            {
                queue_ok = VirtioQueueMsixVectorSet(&layout, &dev->q, /*msix_entry=*/0) &&
                           (dev->config_vector == 0u ||
                            VirtioConfigMsixVectorSet(&layout, virtio_irq_contract::kConfigMsixEntry));
            }
            if (queue_ok)
            {
                VirtioMarkDriverOk(&layout);
                ok = !VirtioPciDeviceGone(&layout) && VirtioBlkDriverOkLatched(&layout);
            }
        }
        if (ok)
        {
            __atomic_store_n(&dev->giveup_logged, false, __ATOMIC_RELAXED);
            __atomic_store_n(&dev->quiesced, false, __ATOMIC_RELEASE);
            __atomic_store_n(&dev->quiesce_started, false, __ATOMIC_RELEASE);
            __atomic_store_n(&dev->up, true, __ATOMIC_RELEASE);
            KLOG_INFO_V("drivers/virtio/blk", "device re-initialised after quiesce; attempt",
                        static_cast<u64>(__atomic_load_n(&dev->reinit_attempts, __ATOMIC_RELAXED)));
        }
        else
        {
            // Probe re-enabled bus mastering: stop the function again and
            // restart the cool-down. The policy gives up at max attempts.
            // An unconfirmed park is final here as in QuiesceDevice: the
            // queue may have been reprogrammed at these ring pages.
            // A re-probe whose own reset was never acknowledged comes back
            // not present with the stuck status (VirtioPciProbe parked it).
            // A function that reads all-ones (gone) counts as unconfirmed
            // too, so even one transient all-ones read ends re-init for good.
            if ((layout.present && !ParkKeepingDmaDomain(layout)) ||
                (!layout.present && layout.device_status_after_reset != 0u))
                __atomic_store_n(&dev->reset_unconfirmed, true, __ATOMIC_RELEASE);
            __atomic_store_n(&dev->quiesce_tick, duetos::arch::TimerTicks(), __ATOMIC_RELEASE);
            KLOG_WARN_V("drivers/virtio/blk", "re-init failed; device stays down, attempt",
                        static_cast<u64>(__atomic_load_n(&dev->reinit_attempts, __ATOMIC_RELAXED)));
        }
    }
    __atomic_store_n(&dev->reinit_busy, 0u, __ATOMIC_RELEASE);
    return ok;
}

i32 VirtioBlkBlockRequest(DeviceState* dev, u64 lba, u32 count, void* buf, bool is_write)
{
    if (dev == nullptr || !VirtioBlkTryReinit(dev) || buf == nullptr || count == 0)
        return -1;
    if (VirtioPciDeviceGone(&dev->layout))
    {
        __atomic_store_n(&dev->up, false, __ATOMIC_RELEASE);
        return -1;
    }
    if (is_write && !VirtioBlkAllowsDiskMutation(dev->read_only))
        return -1;

    // The block layer already bounds-checked against sector_count and
    // bounced any buffer outside the kernel direct map (block.h contract),
    // so the data buffer is one physically contiguous direct-map range.
    // Refuse rather than panic if a caller ever bypasses the layer.
    const u64 byte_len = u64(count) * dev->sector_size;
    mm::PhysAddr data_phys = 0;
    if (!duetos::drivers::storage::BlockBufferIsDmaDirect(buf, byte_len) ||
        !mm::TryVirtToPhys(reinterpret_cast<uptr>(buf), &data_phys) || data_phys == 0)
    {
        KLOG_WARN("drivers/virtio/blk", "data buffer outside the kernel direct map; request refused");
        return -1;
    }
    // DP-20: the block layer bounces buffers outside the device's domain
    // (BlockDesc::dma_device); refuse one that still is not reachable.
    mm::DmaDevice* const dma = __atomic_load_n(&dev->layout.dma_device, __ATOMIC_ACQUIRE);
    if (dma != nullptr && !mm::DmaRangeIsMapped(*dma, data_phys, byte_len))
    {
        KLOG_WARN("drivers/virtio/blk", "data buffer not registered in the device's DMA domain; request refused");
        return -1;
    }

    BlkSubmit sub = {};
    sub.hdr_type = is_write ? kBlkTypeOut : kBlkTypeIn;
    if (!VirtioBlkLbaToSector(lba, dev->sector_size, &sub.sector))
        return -1;
    sub.mid_phys = data_phys;
    sub.mid_len = static_cast<u32>(byte_len);
    // Direction depends on op: device-write for reads (the device
    // fills our buffer), driver-write for writes.
    sub.mid_device_writes = !is_write;
    return VirtioBlkSubmitAndWait(dev, sub);
}

i32 VirtioBlkBlockRead(void* cookie, u64 lba, u32 count, void* buf)
{
    return VirtioBlkBlockRequest(static_cast<DeviceState*>(cookie), lba, count, buf, /*is_write=*/false);
}

i32 VirtioBlkBlockWrite(void* cookie, u64 lba, u32 count, const void* buf)
{
    if (::duetos::core::BootNoDiskWrite())
        return -1;
    // Write data is driver-write in the chain (host reads from
    // the buffer), so the device doesn't touch our buffer — the
    // const_cast strips the C-side promise, not the actual
    // mutability. Safe because the descriptor flags omit
    // kVirtqDescWrite for the data descriptor on a write.
    return VirtioBlkBlockRequest(static_cast<DeviceState*>(cookie), lba, count, const_cast<void*>(buf),
                                 /*is_write=*/true);
}

i32 VirtioBlkBlockFlush(void* cookie)
{
    auto* dev = static_cast<DeviceState*>(cookie);
    const VirtioBlkFlushAction action = VirtioBlkDecideFlush(
        dev != nullptr && VirtioBlkTryReinit(dev), ::duetos::core::BootNoDiskWrite(), dev != nullptr && dev->flush);
    if (action == VirtioBlkFlushAction::Fail)
        return -1;
    if (action == VirtioBlkFlushAction::NoOpSuccess)
        return 0;
    if (action == VirtioBlkFlushAction::Unsupported)
        return duetos::drivers::storage::kBlockFlushUnsupported;

    // VIRTIO_BLK_T_FLUSH: header.sector is ignored, no data
    // descriptor — the chain is header + status only (mid_len ==
    // 0). Sector field set to 0 for cleanliness.
    BlkSubmit sub = {};
    sub.hdr_type = kBlkTypeFlush;
    sub.sector = 0;
    return VirtioBlkSubmitAndWait(dev, sub);
}

// VIRTIO_BLK_T_DISCARD with a single 16-byte range descriptor.
// Chain shape: header (driver-write 16 B) -> range payload
// (driver-write 16 B) -> status (device-write 1 B). The range
// payload lives in the claimed slot's scratch region at offset
// 32 — SubmitAndWait synthesises it once the slot is known.
i32 VirtioBlkBlockDiscard(void* cookie, u64 lba, u32 count)
{
    auto* dev = static_cast<DeviceState*>(cookie);
    if (dev == nullptr || !VirtioBlkTryReinit(dev))
        return -1;
    if (count == 0)
        return -1;
    if (::duetos::core::BootNoDiskWrite())
        return -1;
    if (!dev->discard)
        return 0; // Hint dropped — caller treats this as success.
    if (dev->read_only)
        return -1;

    BlkSubmit sub = {};
    sub.hdr_type = kBlkTypeDiscard;
    sub.sector = 0; // ignored for discard — range is in the payload
    sub.is_discard = true;
    if (!VirtioBlkLbaToSector(lba, dev->sector_size, &sub.discard_sector) ||
        !VirtioBlkDiscardSectors(count, dev->sector_size, &sub.discard_sectors))
        return -1;
    return VirtioBlkSubmitAndWait(dev, sub);
}

constinit const duetos::drivers::storage::BlockOps kBlkOps = {
    /*.read = */ &VirtioBlkBlockRead,
    /*.write = */ &VirtioBlkBlockWrite,
    /*.flush = */ &VirtioBlkBlockFlush,
    /*.discard = */ &VirtioBlkBlockDiscard,
};

// VIRTIO_BLK_F_RO: no write op, so BlockDeviceIsWritable reports the disk
// read-only (VirtioBlkRegisterWriteOp). Discard stays wired and refuses on
// read_only (a dropped discard would read as success).
constinit const duetos::drivers::storage::BlockOps kBlkOpsRO = {
    /*.read = */ &VirtioBlkBlockRead,
    /*.write = */ nullptr,
    /*.flush = */ &VirtioBlkBlockFlush,
    /*.discard = */ &VirtioBlkBlockDiscard,
};

// A probe that fails after VirtioQueueSetup: stop the function first (BME off
// plus reset; the DMA identity is kept so the frees below can unmap from it),
// then return the MSI-X vectors and free the ring and scratch pages. If the
// stop is not confirmed the device may still own a ring, so every page and
// vector stays allocated (bounded leak, one WARN). VirtioInit parks the
// function again and releases the DMA identity. Returns true when freed.
bool UnwindFailedProbe(const VirtioPciLayout& layout, u8 irq_vector, u8 config_vector, mm::PhysAddr hdr_phys)
{
    if (!ParkKeepingDmaDomain(layout))
    {
        KLOG_WARN("drivers/virtio/blk", "failed probe: device stop unconfirmed; rings and vectors kept allocated");
        return false;
    }
    if (irq_vector != 0u)
        duetos::arch::IrqFreeVector(irq_vector);
    if (config_vector != 0u)
        duetos::arch::IrqFreeVector(config_vector);
    VirtioQueueTeardown(&g_blk.q);
    if (hdr_phys != mm::kNullFrame)
        VirtioDmaFreePage(&layout, hdr_phys);
    return true;
}

} // namespace

u64 VirtioBlkMissedIrqCompletions()
{
    return (g_blk.irq_vector != 0) ? __atomic_load_n(&g_blk.chunk_recoveries, __ATOMIC_RELAXED) : 0u;
}

bool VirtioBlkIsAttached(pci::DeviceAddress addr)
{
    return __atomic_load_n(&g_blk.attached, __ATOMIC_ACQUIRE) && virtio_irq_contract::SameBdf(g_blk.layout.addr, addr);
}

// Device Manager eject, called from UI dispatch: never sleeps on
// WaitQueueBlockTimeout (FL-l18-virtio-blk-eject-blocks). While a re-init,
// another detach, an in-flight quiesce, or any request slot is active,
// nothing is torn down and Busy is returned so the caller can retry.
VirtioDetachResult VirtioBlkDetach(pci::DeviceAddress addr)
{
    // Try-acquire `reinit_busy` to serialise with VirtioBlkTryReinit and any
    // peer detach without sleeping.
    if (__atomic_exchange_n(&g_blk.reinit_busy, 1u, __ATOMIC_ACQ_REL) != 0u)
    {
        auto flags = sync::SpinLockAcquire(g_blk.vq_lock);
        const bool mine =
            __atomic_load_n(&g_blk.attached, __ATOMIC_ACQUIRE) && virtio_irq_contract::SameBdf(g_blk.layout.addr, addr);
        sync::SpinLockRelease(g_blk.vq_lock, flags);
        return mine ? VirtioDetachResult::Busy : VirtioDetachResult::NotMine;
    }

    // Check ownership, in-flight quiesce, and in-flight slots atomically
    // under vq_lock. Clearing `up` under the same lock guarantees ClaimSlot
    // cannot admit a new request once every slot is observed idle.
    VirtioDetachResult early = VirtioDetachResult::Detached;
    {
        auto flags = sync::SpinLockAcquire(g_blk.vq_lock);
        if (!__atomic_load_n(&g_blk.attached, __ATOMIC_ACQUIRE) ||
            !virtio_irq_contract::SameBdf(g_blk.layout.addr, addr))
        {
            early = VirtioDetachResult::NotMine;
        }
        else
        {
            const bool quiesce_in_flight = __atomic_load_n(&g_blk.quiesce_started, __ATOMIC_ACQUIRE) &&
                                           !__atomic_load_n(&g_blk.quiesced, __ATOMIC_ACQUIRE);
            bool any_in_use = false;
            for (u8 i = 0u; i < g_blk.num_slots && i < kBlkSlots; ++i)
            {
                if (g_blk.slots[i].in_use != 0u)
                {
                    any_in_use = true;
                    break;
                }
            }
            if (quiesce_in_flight || any_in_use)
                early = VirtioDetachResult::Busy;
            else
                __atomic_store_n(&g_blk.up, false, __ATOMIC_RELEASE);
        }
        sync::SpinLockRelease(g_blk.vq_lock, flags);
    }
    if (early != VirtioDetachResult::Detached)
    {
        __atomic_store_n(&g_blk.reinit_busy, 0u, __ATOMIC_RELEASE);
        return early;
    }

    // All slots are idle, `up` is false (ClaimSlot refuses new requests), we
    // hold `reinit_busy` (VirtioBlkTryReinit cannot revive the device), and
    // no quiesce is in flight. If an earlier failed request already finished
    // quiescing (`quiesce_started && quiesced`), QuiesceDevice is a no-op and
    // `reset_unconfirmed` is already final; otherwise we park inline with no
    // sleep.
    QuiesceDevice(&g_blk, /*wait_for_quiesced=*/false);
    __atomic_store_n(&g_blk.attached, false, __ATOMIC_RELEASE);
    // A park that was never confirmed (BME did not read back clear, or the
    // reset was not acknowledged: here, in an earlier failed request's
    // quiesce, or in a failed re-init) leaves a device that may still own a
    // descriptor and signal either MSI-X entry. Nothing it can reach may be
    // recycled: both vectors, the rings and the slot scratch page stay
    // allocated (bounded leak), and only the DMA identity goes, fail-closed.
    const bool park_unconfirmed = __atomic_load_n(&g_blk.reset_unconfirmed, __ATOMIC_ACQUIRE);
    // Retire the block handle (and every partition view on it) so an old
    // handle can never reach a re-probed disk with stale geometry; the next
    // successful probe registers a fresh one. Before the DMA identity goes away below:
    // unregistering releases the block layer's bounce buffer for this
    // device, which is mapped in that domain. That release is safe even
    // under an unconfirmed park: the persistent bounce exists only for an
    // isolated domain (block.cpp AcquireBounce uses per-call heap memory
    // otherwise), and FreeDmaCoherent unmaps it from the domain, waiting for
    // the IOTLB flush, before the frames are recycled (leaked if that fails).
    const u32 old_handle =
        __atomic_exchange_n(&g_blk.block_handle, duetos::drivers::storage::kBlockHandleInvalid, __ATOMIC_ACQ_REL);
    if (old_handle != duetos::drivers::storage::kBlockHandleInvalid)
        (void)duetos::drivers::storage::BlockDeviceUnregister(old_handle);
    if (park_unconfirmed)
    {
        // Quarantine both vectors: the fields are cleared so no later path
        // frees them, but the IDT handlers stay bound. A stray completion
        // only drains g_blk.q (kept allocated) and a stray config change is
        // ignored while `up` is false.
        KLOG_WARN_2V("drivers/virtio/blk", "detach: device stop unconfirmed; rings, scratch and MSI-X vectors kept",
                     "irq", static_cast<u64>(g_blk.irq_vector), "config", static_cast<u64>(g_blk.config_vector));
        g_blk.irq_vector = 0u;
        g_blk.config_vector = 0u;
    }
    else
    {
        // The park was confirmed, so neither MSI-X entry can fire: return
        // both vectors to the pool (IrqFreeVector clears the handlers).
        if (g_blk.irq_vector != 0u)
        {
            duetos::arch::IrqFreeVector(g_blk.irq_vector);
            g_blk.irq_vector = 0u;
        }
        if (g_blk.config_vector != 0u)
        {
            duetos::arch::IrqFreeVector(g_blk.config_vector);
            g_blk.config_vector = 0u;
        }
    }
    duetos::sched::WaitQueueWakeAll(&g_blk.cq_wait);
    duetos::sched::WaitQueueWakeAll(&g_blk.slot_free_wait);

    // Tear down virtqueue & scratch page only for a confirmed park and when
    // no waiter still holds a request slot; otherwise retain DMA safely.
    bool any_in_use = false;
    {
        auto flags = sync::SpinLockAcquire(g_blk.vq_lock);
        for (u8 i = 0u; i < g_blk.num_slots && i < kBlkSlots; ++i)
        {
            if (g_blk.slots[i].in_use != 0u)
            {
                any_in_use = true;
                break;
            }
        }
        sync::SpinLockRelease(g_blk.vq_lock, flags);
    }
    // GAP: a retained g_blk.q stays `up`, so VirtioQueueSetup refuses every
    // later virtio-blk probe and the disk cannot re-attach for the rest of the
    // boot (fail-safe) — revisit with a quarantine list for retained rings.
    const bool retain_dma = any_in_use || park_unconfirmed;
    // The frees run outside vq_lock: each one unmaps from the DMA domain and
    // waits for the IOTLB flush (process context only, dma.h). Nothing can
    // claim a slot meanwhile: `up` is false and this task holds reinit_busy.
    if (!retain_dma)
    {
        VirtioQueueTeardown(&g_blk.q);
        VirtioDmaFreePage(&g_blk.layout, g_blk.hdr_phys);
        g_blk.hdr_phys = mm::kNullFrame;
        g_blk.hdr_virt = nullptr;
    }
    // Release the DMA identity (QuiesceDevice kept it). The domain is
    // destroyed fail-closed, so pages retained for an unwinding waiter or a
    // device whose stop was never confirmed are unreachable from here on
    // behind an isolating IOMMU (and never recycled without one).
    if (g_blk.layout.dma_device != nullptr)
    {
        mm::DmaDeviceDetach(g_blk.layout.dma_device);
        __atomic_store_n(&g_blk.layout.dma_device, static_cast<mm::DmaDevice*>(nullptr), __ATOMIC_RELEASE);
    }
    if (!retain_dma)
    {
        auto flags = sync::SpinLockAcquire(g_blk.vq_lock);
        g_blk.layout = {};
        sync::SpinLockRelease(g_blk.vq_lock, flags);
    }
    __atomic_store_n(&g_blk.reinit_busy, 0u, __ATOMIC_RELEASE);
    KLOG_WARN("drivers/virtio/blk", "detached (surprise removal / explicit detach)");
    return VirtioDetachResult::Detached;
}

bool VirtioBlkProbe(const VirtioPciLayout& L)
{
    if (__atomic_load_n(&g_blk.attached, __ATOMIC_ACQUIRE))
    {
        // Second virtio-blk device — v0 supports only one. The
        // probe still acks/drives the device so it doesn't sit
        // half-negotiated, but skips registration.
        KLOG_WARN("drivers/virtio/blk", "second device detected; v0 supports only one");
        return false;
    }

    VirtioPciLayout layout = L;
    const u64 dev_features =
        (static_cast<u64>(layout.device_features_hi) << 32) | static_cast<u64>(layout.device_features_lo);
    u64 want = kFeatureVersion1;
    want |= dev_features & (kBlkFeatureSegMax | kBlkFeatureGeometry | kBlkFeatureRo | kBlkFeatureBlkSize |
                            kBlkFeatureFlush | kBlkFeatureDiscard);

    if (!VirtioNegotiate(&layout, want))
    {
        KLOG_WARN("drivers/virtio/blk", "feature negotiation failed");
        return false;
    }

    // virtio_blk_config layout (virtio 1.2 §5.2.4):
    //   u64 capacity: ALWAYS in 512-byte sectors, whatever blk_size says
    //   u32 size_max, seg_max, ...
    //   u32 blk_size at offset 20 (when F_BLK_SIZE negotiated): the logical
    //       block size this driver registers; the protocol stays in 512-byte
    //       sectors (VirtioBlkLbaToSector / VirtioBlkCapacityToBlocks)
    // Each field is read only when the config window covers it.
    u64 capacity_sectors = 0;
    u32 sector_size = kBlkProtocolSectorBytes;
    if (layout.device_cfg != nullptr && VirtioDeviceCfgCovers(layout.device_cfg_length, 0u, 8u))
    {
        // Capacity is 8 bytes at offset 0; do two 32-bit reads to
        // match the 4-byte alignment guarantee.
        const u32 lo = *reinterpret_cast<volatile u32*>(layout.device_cfg + 0);
        const u32 hi = *reinterpret_cast<volatile u32*>(layout.device_cfg + 4);
        capacity_sectors = (static_cast<u64>(hi) << 32) | lo;
        if ((want & kBlkFeatureBlkSize) != 0 && VirtioDeviceCfgCovers(layout.device_cfg_length, 20u, 4u))
        {
            const u32 bs = *reinterpret_cast<volatile u32*>(layout.device_cfg + 20);
            if (bs >= 512 && bs <= 4096 && (bs & (bs - 1)) == 0)
                sector_size = bs;
        }
    }
    const u64 capacity = VirtioBlkCapacityToBlocks(capacity_sectors, sector_size);
    if (capacity == 0 || capacity_sectors == ~u64{0})
    {
        KLOG_WARN("drivers/virtio/blk", "device reports no usable capacity; skipping registration");
        return false;
    }

    if (!VirtioQueueSetup(&layout, &g_blk.q, /*queue_index=*/0, kVirtqDefaultSize))
    {
        KLOG_WARN("drivers/virtio/blk", "requestq setup failed");
        return false;
    }

    // Slot partition: every request shape fits 3 descriptors, so
    // queue_size/3 slots, capped at kBlkSlots. A device whose max
    // queue can't even hold one chain is unusable.
    u8 num_slots = static_cast<u8>(g_blk.q.queue_size / kBlkDescsPerSlot);
    if (num_slots > kBlkSlots)
        num_slots = kBlkSlots;
    if (num_slots == 0)
    {
        KLOG_WARN_V("drivers/virtio/blk", "queue too small for one request chain; size",
                    static_cast<u64>(g_blk.q.queue_size));
        (void)UnwindFailedProbe(layout, /*irq_vector=*/0u, /*config_vector=*/0u, mm::kNullFrame);
        return false;
    }

    // MSI-X completion routing. Must land between VirtioQueueSetup
    // and VirtioMarkDriverOk (the device latches queue_msix_vector
    // before DRIVER_OK). Either failure falls back to polling —
    // the driver works either way, IRQ mode just stops burning the
    // CPU and unlocks real request parallelism.
    VirtioQueue* const queues[1] = {&g_blk.q};
    // The config ISR must not touch a stale handle before registration.
    __atomic_store_n(&g_blk.block_handle, duetos::drivers::storage::kBlockHandleInvalid, __ATOMIC_RELEASE);
    const u8 irq_vector = VirtioBindQueuesMsix(&layout, queues, 1, VirtioBlkIrqHandler);
    u8 config_vector = 0;
    if (irq_vector != 0)
    {
        KLOG_INFO_V("drivers/virtio/blk", "MSI-X bound; IRQ-driven completion armed, vector",
                    static_cast<u64>(irq_vector));
        // Config-change vector on entry 1; routed after the queues
        // because VirtioQueueMsixVectorSet re-parks msix_config.
        config_vector = VirtioBindConfigMsix(&layout, virtio_irq_contract::kConfigMsixEntry, VirtioBlkConfigIrqHandler);
        if (config_vector != 0)
            KLOG_INFO_V("drivers/virtio/blk", "config-change MSI-X armed (capacity resize), vector",
                        static_cast<u64>(config_vector));
        else
            KLOG_INFO("drivers/virtio/blk", "config-change MSI-X unavailable; runtime resize not observed");
    }
    else
    {
        KLOG_INFO("drivers/virtio/blk", "MSI-X unavailable — polling mode");
    }

    // Spec §3.1.1 step 8 — queue is up, finalise the device.
    VirtioMarkDriverOk(&layout);

    // One shared scratch page, carved into kBlkSlots 64-byte
    // per-slot regions (header / status / discard payload — see
    // the slot-geometry constants).
    // Mapped in the device's DMA domain (DP-20); zeroed by the allocator.
    u64 hdr_phys = 0;
    void* hdr_virt = nullptr;
    if (!VirtioDmaAllocPage(&layout, &hdr_phys, &hdr_virt))
    {
        KLOG_WARN("drivers/virtio/blk", "header page alloc failed");
        (void)UnwindFailedProbe(layout, irq_vector, config_vector, mm::kNullFrame);
        return false;
    }
    g_blk.hdr_phys = hdr_phys;
    g_blk.hdr_virt = static_cast<u8*>(hdr_virt);

    g_blk.layout = layout;
    g_blk.sector_size = sector_size;
    g_blk.sector_count = capacity;
    g_blk.read_only = ((want & kBlkFeatureRo) != 0);
    g_blk.discard = ((want & kBlkFeatureDiscard) != 0);
    g_blk.flush = ((want & kBlkFeatureFlush) != 0);
    g_blk.irq_vector = irq_vector;
    g_blk.config_vector = config_vector;
    g_blk.num_slots = num_slots;
    g_blk.features = want;
    g_blk.reinit_attempts = 0u;
    __atomic_store_n(&g_blk.reset_unconfirmed, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_blk.giveup_logged, false, __ATOMIC_RELAXED);
    __atomic_store_n(&g_blk.quiesce_tick, 0u, __ATOMIC_RELAXED);
    // A re-probe after a detach or quiesce starts with a live device: the
    // next failed request must park it again, not see the old latch.
    __atomic_store_n(&g_blk.quiesced, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_blk.quiesce_started, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_blk.attached, true, __ATOMIC_RELEASE);
    __atomic_store_n(&g_blk.up, true, __ATOMIC_RELEASE);

    duetos::drivers::storage::BlockDesc desc{};
    desc.name = "vblk0";
    desc.ops = VirtioBlkRegisterWriteOp(g_blk.read_only) ? &kBlkOps : &kBlkOpsRO;
    desc.cookie = &g_blk;
    desc.sector_size = sector_size;
    desc.sector_count = capacity;
    desc.requires_direct_map_buffer = true; // one data descriptor from VirtToPhys(buf)
    desc.dma_device = layout.dma_device;    // bounce buffers outside the device's domain
    const u32 h = duetos::drivers::storage::BlockDeviceRegister(desc);
    if (h == duetos::drivers::storage::kBlockHandleInvalid)
    {
        KLOG_WARN("drivers/virtio/blk", "BlockDeviceRegister failed");
        __atomic_store_n(&g_blk.up, false, __ATOMIC_RELEASE);
        __atomic_store_n(&g_blk.attached, false, __ATOMIC_RELEASE);
        // No handle was published, so no request can own a slot: unwind now.
        if (UnwindFailedProbe(layout, irq_vector, config_vector, hdr_phys))
        {
            g_blk.irq_vector = 0u;
            g_blk.config_vector = 0u;
            g_blk.hdr_phys = mm::kNullFrame;
            g_blk.hdr_virt = nullptr;
        }
        // VirtioInit releases the DMA identity for this failed probe.
        g_blk.layout.dma_device = nullptr;
        return false;
    }
    __atomic_store_n(&g_blk.block_handle, h, __ATOMIC_RELEASE);

    KLOG_INFO_2V("drivers/virtio/blk", "attached as block device", "sectors", capacity, "sector-size",
                 static_cast<u64>(sector_size));
    KLOG_INFO_2V("drivers/virtio/blk", "completion mode", "irq-vector(0=poll)", static_cast<u64>(irq_vector),
                 "request-slots", static_cast<u64>(num_slots));
    // Read / Write / Flush / Discard are all wired through the
    // BlockOps vtable. Concurrent callers are safe: up to
    // num_slots requests fly in parallel under IRQ completion;
    // poll mode serialises on req_lock (see the file-level
    // comment for the full model).
    return true;
}

// ===================================================================
// Boot self-test — IRQ-driven completion + multi-in-flight.
//
// Sibling pattern: BlockOwnedRegionSelfTest (block.h). Spawns
// kStLanes worker tasks doing interleaved BlockDeviceRead/Write
// of distinct patterned LBAs against vblk0, so several requests
// are genuinely in flight at once, then verifies contents and
// that completions flowed through the ISR. Write-mode only on a
// writable disk that carries the scratch marker
// (VirtioBlkSelfTestMayWrite); any other disk is somebody's data
// and gets read-only checks.
// ===================================================================

namespace
{

constexpr u32 kStRounds = 8;
static_assert(kStRounds * 2u == kBlkSelfTestRequestsPerLane, "join budget must cover every request of a lane");

struct StWorkerCtx
{
    u32 lane;
    u32 handle;
    u32 generation; // of the disk whose sector 0 was checked
    u64 lba;
    u32 verify_bytes; // min(sector_size, 4096)
    bool write_mode;
};

StWorkerCtx g_st_ctx[kStLanes];
volatile u8 g_st_done[kStLanes];
volatile u8 g_st_fail[kStLanes]; // 0 = ok, else sub-check code
volatile u32 g_st_reqs[kStLanes];

void SerialWriteDec(u64 v)
{
    char buf[21];
    u32 i = 20;
    buf[20] = '\0';
    do
    {
        buf[--i] = static_cast<char>('0' + (v % 10));
        v /= 10;
    } while (v != 0 && i > 0);
    duetos::arch::SerialWrite(&buf[i]);
}

void StFail(u64 code)
{
    KLOG_WARN_V("drivers/virtio/blk", "selftest FAIL — sub-check", code);
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, code);
    duetos::arch::SerialWrite("[virtio-blk-selftest] FAIL\n");
}

void VirtioBlkSelfTestWorker(void* arg)
{
    auto* ctx = static_cast<StWorkerCtx*>(arg);
    // Registered in the device's DMA domain (DP-20), so the block layer
    // passes them straight through instead of bouncing.
    u64 wbuf_phys = 0;
    u64 rbuf_phys = 0;
    void* wbuf_virt = nullptr;
    void* rbuf_virt = nullptr;
    const bool w_ok = VirtioDmaAllocPage(&g_blk.layout, &wbuf_phys, &wbuf_virt);
    const bool r_ok = VirtioDmaAllocPage(&g_blk.layout, &rbuf_phys, &rbuf_virt);
    if (!w_ok || !r_ok)
    {
        VirtioDmaFreePage(&g_blk.layout, wbuf_phys);
        VirtioDmaFreePage(&g_blk.layout, rbuf_phys);
        g_st_fail[ctx->lane] = 2;
        g_st_done[ctx->lane] = 1;
        return;
    }
    u8* wbuf = static_cast<u8*>(wbuf_virt);
    u8* rbuf = static_cast<u8*>(rbuf_virt);
    const u32 n = ctx->verify_bytes;

    using duetos::drivers::storage::BlockDeviceReadForGeneration;
    using duetos::drivers::storage::BlockDeviceWriteForGeneration;

    for (u32 round = 0; round < kStRounds && g_st_fail[ctx->lane] == 0; ++round)
    {
        if (ctx->write_mode)
        {
            // Distinct per-lane / per-round pattern so a slot or
            // descriptor mix-up across in-flight requests shows up
            // as a miscompare, not a silent pass.
            for (u32 i = 0; i < n; ++i)
                wbuf[i] = static_cast<u8>((ctx->lane * 0x35u) ^ (round * 0x5Bu) ^ i);
            if (BlockDeviceWriteForGeneration(ctx->handle, ctx->generation, ctx->lba, 1, wbuf) != 0)
            {
                g_st_fail[ctx->lane] = 3;
                break;
            }
            g_st_reqs[ctx->lane] = g_st_reqs[ctx->lane] + 1;
            for (u32 i = 0; i < n; ++i)
                rbuf[i] = 0;
            if (BlockDeviceReadForGeneration(ctx->handle, ctx->generation, ctx->lba, 1, rbuf) != 0)
            {
                g_st_fail[ctx->lane] = 4;
                break;
            }
            g_st_reqs[ctx->lane] = g_st_reqs[ctx->lane] + 1;
            for (u32 i = 0; i < n; ++i)
            {
                if (rbuf[i] != wbuf[i])
                {
                    g_st_fail[ctx->lane] = 5;
                    break;
                }
            }
        }
        else
        {
            // Read-only lane: the content is unverifiable, but the
            // request must still round-trip through the IRQ path.
            if (BlockDeviceReadForGeneration(ctx->handle, ctx->generation, ctx->lba, 1, rbuf) != 0)
            {
                g_st_fail[ctx->lane] = 4;
                break;
            }
            g_st_reqs[ctx->lane] = g_st_reqs[ctx->lane] + 1;
        }
        // Yield between rounds so the lanes genuinely interleave
        // instead of one lane draining its rounds back-to-back.
        duetos::sched::SchedYield();
    }

    VirtioDmaFreePage(&g_blk.layout, wbuf_phys);
    VirtioDmaFreePage(&g_blk.layout, rbuf_phys);
    g_st_done[ctx->lane] = 1;
}

} // namespace

void VirtioBlkSelfTest()
{
    using namespace duetos::drivers::storage;

    if (!g_blk.up)
        return; // no virtio-blk on this machine — nothing to test
    if (g_blk.irq_vector == 0)
    {
        // Polling mode is a legitimate fallback (no MSI-X on this
        // transport); the IRQ path simply isn't testable here.
        KLOG_DEBUG("drivers/virtio/blk", "selftest skipped — polling mode (no MSI-X)");
        return;
    }

    const u32 handle = g_blk.block_handle;
    const u32 generation = BlockDeviceGeneration(handle);
    bool write_mode = BlockDeviceIsWritable(handle) && VirtioBlkAllowsDiskMutation(g_blk.read_only);

    // Scratch-marker check. The probe read also covers the "device
    // readable at all" gate.
    {
        u64 sig_phys = 0;
        void* sig_virt = nullptr;
        if (!VirtioDmaAllocPage(&g_blk.layout, &sig_phys, &sig_virt))
        {
            KLOG_WARN("drivers/virtio/blk", "selftest skipped — frame alloc failed");
            return;
        }
        u8* sig = static_cast<u8*>(sig_virt);
        if (BlockDeviceReadForGeneration(handle, generation, 0, 1, sig) != 0)
        {
            VirtioDmaFreePage(&g_blk.layout, sig_phys);
            StFail(1);
            return;
        }
        write_mode = write_mode && VirtioBlkSelfTestMayWrite(sig, g_blk.sector_size, g_blk.sector_count);
        VirtioDmaFreePage(&g_blk.layout, sig_phys);
    }

    if (write_mode)
    {
        // Register the scratch range as DuetOS-owned so the test
        // passes even when the owned-write chokepoint is armed in
        // Deny mode (the test IS a legitimate writer of this raw
        // scratch region).
        (void)BlockOwnedRegionAddForGeneration(handle, generation, kStLbaBase, kStLanes * kStLaneStride,
                                               "virtio-blk-selftest");
    }

    const u32 verify_bytes = (g_blk.sector_size <= 4096) ? g_blk.sector_size : 4096;
    for (u32 lane = 0; lane < kStLanes; ++lane)
    {
        g_st_done[lane] = 0;
        g_st_fail[lane] = 0;
        g_st_reqs[lane] = 0;
        g_st_ctx[lane].lane = lane;
        g_st_ctx[lane].handle = handle;
        g_st_ctx[lane].generation = generation;
        // Write lanes scribble well past any boot-sector tooling
        // might care about; read-only lanes (any disk without the
        // marker) stay within the always-valid low LBAs instead —
        // capacity != 0 was checked at probe time.
        g_st_ctx[lane].lba = write_mode ? (kStLbaBase + lane * kStLaneStride) : (lane % g_blk.sector_count);
        g_st_ctx[lane].verify_bytes = verify_bytes;
        g_st_ctx[lane].write_mode = write_mode;
        if (duetos::sched::SchedCreate(&VirtioBlkSelfTestWorker, &g_st_ctx[lane], "vblk-selftest") == nullptr)
        {
            // Mark the unspawned lane done/failed so the join loop
            // below doesn't wait the full budget for it.
            g_st_fail[lane] = 6;
            g_st_done[lane] = 1;
        }
    }

    // Join with a generous budget (the lanes sleep on the IRQ wait
    // queue, not the CPU): one request's hard ceiling plus slack, so a
    // lane inside a slow-but-live request never trips StFail(7).
    const u64 join_ticks = VirtioBlkSelfTestJoinTicks(duetos::arch::IsEmulator());
    const u64 deadline = duetos::arch::TimerTicks() + join_ticks;
    bool all_done = false;
    while (!all_done)
    {
        all_done = true;
        for (u32 lane = 0; lane < kStLanes; ++lane)
        {
            if (g_st_done[lane] == 0)
                all_done = false;
        }
        if (all_done)
            break;
        if (duetos::arch::TimerTicks() >= deadline)
        {
            StFail(7); // worker(s) wedged — IRQ completion never woke them
            return;
        }
        duetos::sched::SchedSleepTicks(1);
    }

    u64 total_reqs = 0;
    for (u32 lane = 0; lane < kStLanes; ++lane)
    {
        if (g_st_fail[lane] != 0)
        {
            StFail(g_st_fail[lane]);
            return;
        }
        total_reqs += g_st_reqs[lane];
    }

    // The point of the test: completions must have flowed through
    // the ISR, not a poll loop. irq_completions only advances
    // inside VirtioBlkIrqHandler.
    if (g_blk.irq_completions == 0)
    {
        StFail(8);
        return;
    }

    {
        duetos::arch::SerialLineGuard line;
        duetos::arch::SerialWrite("[virtio-blk-selftest] PASS (irq-completion, ");
        SerialWriteDec(total_reqs);
        duetos::arch::SerialWrite(write_mode ? " requests, read-write)\n" : " requests, read-only)\n");
    }
}

#endif // !DUETOS_VIRTIO_BLK_PURE_ONLY

} // namespace duetos::drivers::virtio
