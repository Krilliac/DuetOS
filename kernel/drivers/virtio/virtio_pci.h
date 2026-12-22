#pragma once

#include "drivers/input/pointer_abs.h"
#include "drivers/pci/pci.h"
#include "util/types.h"

namespace duetos::mm
{
struct DmaDevice;
} // namespace duetos::mm

/*
 * DuetOS — shared VirtIO 1.0 PCI transport.
 *
 * The virtio-gpu driver currently carries its own inline copy of
 * this transport code (kernel/drivers/gpu/virtio_gpu.cpp). The
 * goal of this header is to host the canonical version that the
 * net / block / rng / console / balloon drivers (and, when the
 * refactor is cheap, virtio-gpu itself) share. The 1.0 modern
 * PCI device + capability layout is fixed by the spec and the
 * same for every device class.
 *
 * Public surface:
 *   - VirtioPciLayout  — pointers + phys addresses for the four
 *                        BAR-mapped config regions of a virtio
 *                        device (common / notify / isr / device).
 *   - VirtioPciProbe   — walk a PCI device's caps list, map each
 *                        cap region, reset + ack the device,
 *                        snapshot num_queues + device_features.
 *   - VirtioNegotiate  — drive the device through FEATURES_OK with
 *                        a caller-supplied feature mask. DRIVER_OK
 *                        is left to the per-device probe via
 *                        VirtioMarkDriverOk (spec §3.1.1 ordering).
 *   - VirtioDeviceIdFor*  — convenience: the modern (0x1040+id)
 *                        and transitional device IDs by class.
 *
 * Queue-setup helpers (descriptor / avail / used pages, queue
 * select, notify) are pending — see `kernel/drivers/virtio/`
 * follow-on slices. v0 hosts the probe + status path so the
 * per-device drivers can come online behind a single transport.
 *
 * Context: kernel. Probe runs from boot; no IRQ context. Status
 * MMIO writes use volatile + explicit ordering.
 */

namespace duetos::drivers::virtio
{

// Red Hat / QEMU VirtIO PCI vendor ID. Every modern virtio device
// (transitional or modern) sits behind this vendor.
inline constexpr u16 kVirtioVendorId = 0x1AF4;

// Modern device-id base (virtio 1.0 §4.1.2.1).
//   device-id = kVirtioDeviceIdBase + virtio_subsystem_id
inline constexpr u16 kVirtioDeviceIdBase = 0x1040;

// Per-class virtio subsystem IDs (virtio 1.0 §5).
enum class VirtioClass : u16
{
    kInvalid = 0,
    kNetwork = 1,
    kBlock = 2,
    kConsole = 3,
    kEntropy = 4,
    kBalloon = 5,
    kScsi = 8,
    kGpu = 16,
    kInput = 18,
    kSocket = 19,
};

// Outcome of a single-function detach (Device Manager eject). The request
// never sleeps: a driver whose device is in the middle of a command reports
// Busy and nothing is torn down, so the caller can report it and retry.
enum class VirtioDetachResult : u8
{
    NotMine,  // no attached function at this address
    Busy,     // the function is attached but its driver is mid-command; retry
    Detached, // the function was stopped and released
};

// Common-config status bits (virtio 1.0 §2.1).
inline constexpr u8 kStatusAck = 0x01;
inline constexpr u8 kStatusDriver = 0x02;
inline constexpr u8 kStatusDriverOk = 0x04;
inline constexpr u8 kStatusFeaturesOk = 0x08;
inline constexpr u8 kStatusFailed = 0x80;

// Common-config feature bits shared by every device (virtio 1.0
// §6). Per-device feature bits sit below 32.
inline constexpr u64 kFeatureVersion1 = 1ULL << 32;
// VIRTIO_F_ACCESS_PLATFORM (virtio 1.1 §6, feature bit 33): the device's
// DMA goes through the platform IOMMU. Without it a (virtual) device
// bypasses the IOMMU, so a per-device domain would not enforce anything.
// VirtioNegotiate accepts it whenever the device offers it and refuses an
// isolated (Strict) device that does not.
inline constexpr u64 kFeatureAccessPlatform = 1ULL << 33;

// PCIe / MMIO all-ones surprise-removal sentinels. A hot-unplugged or
// link-dropped VirtIO PCI function decodes reads as all-ones at every
// access width.
inline constexpr u8 kVirtioMmioGone8 = 0xFFu;
inline constexpr u16 kVirtioMmioGone16 = 0xFFFFu;
inline constexpr u32 kVirtioMmioGone32 = 0xFFFFFFFFu;

constexpr bool VirtioStatusGone(u8 status)
{
    return status == kVirtioMmioGone8;
}

constexpr bool VirtioMmioGone16(u16 value)
{
    return value == kVirtioMmioGone16;
}

constexpr bool VirtioMmioGone32(u32 value)
{
    return value == kVirtioMmioGone32;
}

constexpr bool VirtioMmioGone(u32 value)
{
    return value == kVirtioMmioGone32;
}

constexpr bool VirtioPciIdGone(u32 vendor_device)
{
    return vendor_device == kVirtioMmioGone32 || static_cast<u16>(vendor_device & 0xFFFFu) == kVirtioMmioGone16;
}

struct VirtioPciLayout
{
    pci::DeviceAddress addr;

    volatile u8* common_cfg;
    u64 common_cfg_phys;
    u32 common_cfg_length;
    volatile u8* notify;
    u64 notify_phys;
    u32 notify_length;
    u32 notify_off_multiplier;
    volatile u8* isr;
    u64 isr_phys;
    u32 isr_length;
    volatile u8* device_cfg;
    u64 device_cfg_phys;
    u32 device_cfg_length;

    // Snapshot taken after the reset + ack + driver bits land.
    u16 num_queues;
    u32 device_features_lo;
    u32 device_features_hi;
    u8 device_status_after_reset;

    // True iff the device responded to the probe + we successfully
    // mapped its common_cfg + read its features. False means the
    // probe found a virtio-marked PCI function but couldn't bring
    // it past the reset stage — caller skips it.
    bool present;

    // The detected virtio subsystem class. Filled from the
    // device's PCI device_id when it matches the modern range
    // (0x1040 + N). Older transitional devices use 0x1000..0x103F
    // and the class has to be inferred elsewhere — they aren't
    // supported by this v0 transport.
    VirtioClass cls;

    // DP-20: the function's DMA identity, attached by VirtioPciProbe before
    // bus mastering is enabled (nullptr for virtio-gpu, whose driver is not
    // converted and keeps the legacy identity domain). Non-owning; released
    // by VirtioPciParkUnclaimed. Every device-visible page must come from
    // VirtioDmaAllocPage / VirtioQueueSetup so it is mapped in the domain.
    mm::DmaDevice* dma_device;
    // VIRTIO_F_ACCESS_PLATFORM was offered and accepted (VirtioNegotiate).
    bool access_platform;
};

constexpr bool VirtioCapRangeValid(u64 bar_size, u32 offset, u32 length)
{
    if (bar_size == 0 || length == 0)
        return false;
    return static_cast<u64>(offset) <= bar_size && static_cast<u64>(length) <= bar_size - static_cast<u64>(offset);
}

// True when the device-specific config window (`device_cfg_length` bytes,
// from the VIRTIO_PCI_CAP_DEVICE_CFG capability) holds `bytes` bytes at
// `offset`. Every class driver checks this before it reads a config field:
// the window is mapped only `length` bytes long, and a device whose config is
// shorter than the field (an older device, a hostile one) must fall back to
// the field's default instead of the driver reading past the capability.
constexpr bool VirtioDeviceCfgCovers(u32 device_cfg_length, u32 offset, u32 bytes)
{
    return bytes != 0u && offset <= device_cfg_length && bytes <= device_cfg_length - offset;
}

constexpr bool VirtioNotifyOffsetValid(u16 queue_notify_off, u32 notify_off_multiplier, u32 notify_length)
{
    if (notify_length == 0)
        return true; // synthetic layout without probed notify_length
    const u64 off = static_cast<u64>(queue_notify_off) * static_cast<u64>(notify_off_multiplier);
    return off <= notify_length && sizeof(u16) <= static_cast<u64>(notify_length) - off;
}

/// Probe a PCI device address for VirtIO. Walks the capabilities
/// list, maps the four cfg regions through `mm::MapMmio`, resets
/// the device, sets ACK + DRIVER status bits, and snapshots
/// num_queues + device_features (low + high halves). Returns a
/// layout with `present=true` on success.
VirtioPciLayout VirtioPciProbe(pci::DeviceAddress addr);

/// Negotiate `driver_features` with the device. Writes the
/// requested mask + sets FEATURES_OK and returns true. DRIVER_OK
/// is NOT set here — the caller installs its virtqueues and then
/// calls `VirtioMarkDriverOk` (spec §3.1.1 step 7 before step 8).
/// Caller must include `kFeatureVersion1` to stay on the modern
/// path. Returns false if the device clears FEATURES_OK (i.e. it
/// doesn't accept the offered subset), or — DP-20 — when the layout's
/// DMA device is IOMMU-isolated (Strict) but the device does not offer
/// VIRTIO_F_ACCESS_PLATFORM: its DMA would bypass the IOMMU, so the bind
/// is refused instead of running unisolated.
bool VirtioNegotiate(VirtioPciLayout* L, u64 driver_features);

/// Map a virtio class enum to the modern PCI device-id (virtio
/// 1.0). Transitional IDs are NOT covered.
inline u16 VirtioModernDeviceId(VirtioClass c)
{
    return static_cast<u16>(kVirtioDeviceIdBase + static_cast<u16>(c));
}

/// Map a PCI device-id back to a virtio class. Returns
/// `kInvalid` for non-modern IDs.
VirtioClass VirtioClassFromDeviceId(u16 device_id);

/// Short human-readable name for a virtio class, used in boot
/// log lines. Returns "unknown" for `kInvalid` / unsupported.
const char* VirtioClassName(VirtioClass c);

// ===================================================================
// Split virtqueue (virtio 1.0 §2.6).
//
// Three host-visible memory regions per queue:
//   - descriptor table: queue_size * VirtqDesc (16 B each)
//   - available ring  : VirtqAvailHdr + queue_size * u16
//   - used ring       : VirtqUsedHdr  + queue_size * VirtqUsedElem
//
// For v0 we cap queue_size at 32 and allocate each region as a
// single 4 KiB frame:
//   desc:  32 * 16 = 512 B    (fits in one page)
//   avail: 4 + 32*2 = 68 B    (fits in one page)
//   used:  4 + 32*8 = 260 B   (fits in one page)
// Drivers that want bigger queues will need a contiguous-pages
// variant — `mm::AllocateContiguousFrames` is the helper for it,
// but no v0 device demands more than 32 entries.
// ===================================================================

struct VirtqDesc
{
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
};

inline constexpr u16 kVirtqDescNext = 0x1;
inline constexpr u16 kVirtqDescWrite = 0x2;

struct VirtqAvailHdr
{
    u16 flags;
    u16 idx;
    // u16 ring[queue_size] follows here.
};

struct VirtqUsedElem
{
    u32 id;
    u32 len;
};

struct VirtqUsedHdr
{
    u16 flags;
    u16 idx;
    // VirtqUsedElem ring[queue_size] follows here.
};

inline constexpr u16 kVirtqDefaultSize = 32;

// VIRTIO_MSI_NO_VECTOR (virtio 1.0 §4.1.4.3) — the common-config
// queue_msix_vector / msix_config value meaning "no MSI-X vector
// assigned". Written by the driver to unroute, read back from the
// device as a refusal.
inline constexpr u16 kVirtioMsiNoVector = 0xFFFF;

struct VirtioQueue
{
    bool up;
    // Set by VirtioQueueTryPop when the device's used ring broke the split
    // virtqueue contract (more completions than buffers published, or an id
    // outside the ring). A faulted queue pops nothing until
    // VirtioQueueReprogram or a fresh VirtioQueueSetup clears it; the driver
    // owning the queue decides how to recover (virtio-blk fails waiters fast
    // and quiesces).
    bool faulted;
    u16 queue_index;   // queue_select value used during setup.
    u16 queue_size;    // capped at the device's advertised max.
    u16 last_used_idx; // last `used->idx` the driver consumed.
    u16 next_avail;    // driver-owned avail->idx counter.
    u16 notify_off;    // device-supplied; multiplied by L.notify_off_multiplier.

    u64 desc_phys;
    u64 avail_phys;
    u64 used_phys;

    volatile VirtqDesc* desc;
    volatile VirtqAvailHdr* avail_hdr;
    volatile u16* avail_ring;
    volatile VirtqUsedHdr* used_hdr;
    volatile VirtqUsedElem* used_ring;

    // Domain the three ring pages are mapped in (copied from the layout at
    // setup; VirtioQueueTeardown unmaps through it). Non-owning.
    mm::DmaDevice* dma_device;
};

/// Allocate + register one split virtqueue against the device.
/// Writes queue_select=queue_index, queue_size=min(advertised, want_size),
/// the three ring phys addresses, queue_enable=1. Caller must
/// have completed `VirtioPciProbe` AND `VirtioNegotiate` already
/// — DRIVER_OK must NOT be set yet (spec §3.1.1 step 7). Returns
/// true on success, false if alloc failed or the device rejected.
bool VirtioQueueSetup(VirtioPciLayout* L, VirtioQueue* q, u16 queue_index, u16 want_size);

/// Route queue `q`'s used-buffer notifications at MSI-X table
/// entry `msix_entry` via the common-config queue_msix_vector
/// register (virtio 1.0 §4.1.4.3). Caller must have routed the
/// MSI-X table entry itself first (pci::PciMsixBindSimple) and
/// must call this after `VirtioQueueSetup` and BEFORE
/// `VirtioMarkDriverOk`. Returns false when the device answers
/// the readback with `kVirtioMsiNoVector` (it refused the route);
/// the caller then releases the IDT vector and polls instead.
bool VirtioQueueMsixVectorSet(VirtioPciLayout* L, VirtioQueue* q, u16 msix_entry);

/// Final DRIVER_OK transition (spec §3.1.1 step 8). Every probe
/// calls this exactly once, after all its `VirtioQueueSetup`
/// calls have succeeded and before it issues any I/O. Idempotent
/// (ORs the status bit).
void VirtioMarkDriverOk(VirtioPciLayout* L);

/// Park a probed VirtIO PCI function that no class driver claimed or whose
/// probe aborted: sets `kStatusFailed` in common_cfg and clears PCI Bus Master
/// Enable using a W1C-safe command-register write.
///
/// Returns true only when Bus Master Enable read back clear AND the device
/// acknowledged the reset (device_status read back 0 within the bounded
/// poll): it can no longer issue DMA and has dropped every queue and buffer
/// it held. False when `L` is null, the function reads as gone, BME still
/// reads set after the write, there is no common_cfg, or the reset poll timed
/// out: the device may still act on buffers it already fetched. A caller must
/// then keep every ring, scratch and buffer page it gave the device allocated
/// (a bounded leak) instead of returning them to the frame allocator. A
/// function that reads as gone counts as unconfirmed too: a surprise removal
/// leaks a few pages rather than trusting a device that stopped answering.
bool VirtioPciParkUnclaimed(VirtioPciLayout* L);

/// Live PCI config + common_cfg surprise-removal check. Returns true when
/// `L` is absent, PCI Vendor/Device reads `0xFFFF`/`0xFFFFFFFF`, or the
/// common_cfg `device_status` byte reads `0xFF`.
bool VirtioPciDeviceGone(const VirtioPciLayout* L);

/// Re-program an already-allocated split virtqueue's physical ring addresses
/// into common_cfg after a controller reset (e.g. S3 resume) without
/// allocating frames or calling `mm::MapMmio`. Zeroes the ring memory and
/// resets `last_used_idx`/`next_avail` before enabling the queue.
bool VirtioQueueReprogram(VirtioPciLayout* L, VirtioQueue* q);

/// Bind MSI-X entry 0 to `handler` and route `queues[0..queue_count-1]` to
/// entry 0 via `VirtioQueueMsixVectorSet`. Must run after `VirtioQueueSetup`
/// and BEFORE `VirtioMarkDriverOk`. On any failure (`Unsupported` MSI-X
/// capability, vector pool exhaustion, or device `kVirtioMsiNoVector` refusal),
/// unroutes any partially routed queues, releases the IDT vector, and returns
/// 0 so the caller degrades gracefully to polling.
u8 VirtioBindQueuesMsix(VirtioPciLayout* L, VirtioQueue* const* queues, u32 queue_count, void (*handler)());

/// Route the device-global configuration-change notification at MSI-X table
/// entry `msix_entry` via common_cfg `msix_config` (virtio 1.0 §4.1.4.3,
/// §4.1.5.1.2). Returns false when the device answers the readback with
/// `kVirtioMsiNoVector` (refused). `kVirtioMsiNoVector` parks the route.
/// NOTE: `VirtioQueueMsixVectorSet` re-parks msix_config, so a driver must
/// route its queues first and the config vector after.
bool VirtioConfigMsixVectorSet(VirtioPciLayout* L, u16 msix_entry);

/// Bind MSI-X table entry `msix_entry` (normally
/// `virtio_irq_contract::kConfigMsixEntry`, after the queues' entry 0) to
/// `handler` and route config-change notifications at it. Must run after
/// `VirtioBindQueuesMsix` and BEFORE `VirtioMarkDriverOk`. On any failure
/// (table too small, vector pool exhausted, device refusal) the route is
/// parked, the IDT vector released, and 0 returned: the driver then simply
/// never sees config changes.
u8 VirtioBindConfigMsix(VirtioPciLayout* L, u16 msix_entry, void (*handler)());

/// Read a 64-bit device-config field at `offset` as two 32-bit reads,
/// retrying (bounded) until `config_generation` is unchanged across the
/// read (virtio 1.0 §2.4.1 / §4.1.4.3.1). IRQ-safe (MMIO reads only).
/// False when the layout has no device_cfg, the offset is out of range, or
/// the generation never settled.
bool VirtioReadDeviceCfg64(const VirtioPciLayout* L, u32 offset, u64* out);

/// Publish one descriptor (or chain) into the queue and notify the
/// device. `desc_head` is the queue-index slot of the chain's head
/// descriptor; the caller is responsible for populating
/// `q->desc[desc_head ...]` first, with the chain terminating at
/// the descriptor whose flags do NOT carry `kVirtqDescNext`.
///
/// Memory ordering: this helper performs the required write
/// barriers so the device sees descriptor contents before
/// `avail->idx`, and the notify write last.
void VirtioQueuePublish(VirtioPciLayout* L, VirtioQueue* q, u16 desc_head);

/// Pop one completion off the used ring. Returns true if a fresh
/// completion was consumed and writes the descriptor head id +
/// bytes-written into the out parameters. Two calling shapes:
/// a busy-poll loop with `pause` (polling-mode drivers), or a
/// drain loop inside an MSI-X handler (IRQ-completion drivers —
/// virtio-blk). Not internally locked: concurrent poppers must
/// serialise on a driver-owned lock.
bool VirtioQueueTryPop(VirtioQueue* q, u32* out_desc_head, u32* out_used_len);

/// Release the three physical frames (desc, avail, used) allocated by
/// `VirtioQueueSetup` and reset `*q` to an unconfigured state. Caller must
/// have quiesced the device (reset + BME off) before freeing DMA rings.
/// Pages mapped in a per-device domain are unmapped first (and leaked if
/// the unmap fails; see mm::FreeDmaCoherent).
void VirtioQueueTeardown(VirtioQueue* q);

/// One zeroed 4 KiB device-visible page for a class driver's buffers (event
/// rings, request headers, RX buffers), mapped read/write in `L`'s DMA domain
/// when it has one. The drop-in replacement for mm::AllocateFrame +
/// PhysToVirt. Process context. False on OOM or a failed IOMMU map.
bool VirtioDmaAllocPage(const VirtioPciLayout* L, u64* phys_out, void** virt_out);

/// Release a page from VirtioDmaAllocPage (unmap first, leak on unmap
/// failure). `phys == 0` is a no-op.
void VirtioDmaFreePage(const VirtioPciLayout* L, u64 phys);

namespace virtio_irq_contract
{

enum class MsixBindMode : u8
{
    IrqDriven,
    PollingFallback,
};

struct MsixBindDecision
{
    MsixBindMode mode;
    u8 active_vector;
    bool release_idt_vector;
    bool unroute_partial_queues;
};

constexpr MsixBindDecision EvaluateMsixBind(bool msix_cap_bound, u8 bound_vector, u32 total_queues, u32 routed_queues)
{
    if (!msix_cap_bound || bound_vector == 0 || total_queues == 0)
    {
        return {
            .mode = MsixBindMode::PollingFallback,
            .active_vector = 0,
            .release_idt_vector = msix_cap_bound && bound_vector != 0,
            .unroute_partial_queues = false,
        };
    }
    if (routed_queues < total_queues)
    {
        return {
            .mode = MsixBindMode::PollingFallback,
            .active_vector = 0,
            .release_idt_vector = true,
            .unroute_partial_queues = routed_queues > 0,
        };
    }
    return {
        .mode = MsixBindMode::IrqDriven,
        .active_vector = bound_vector,
        .release_idt_vector = false,
        .unroute_partial_queues = false,
    };
}

// Config-change MSI-X routing: queues share table entry 0, the
// device-global config-change notification gets entry 1.
inline constexpr u16 kConfigMsixEntry = 1u;
inline constexpr u32 kConfigGenerationMaxAttempts = 8u;

/// Device-config access used by `ReadConfigU64Stable` (MMIO in the kernel,
/// a fake in host tests).
struct ConfigReadOps
{
    u8 (*generation)(void* ctx);
    u32 (*read32)(void* ctx, u32 offset);
    void* ctx;
};

/// virtio 1.0 §2.4.1: re-read until `config_generation` matches before and
/// after the two 32-bit halves. Bounded by `max_attempts`; false when the
/// generation never settled or `ops` is incomplete.
constexpr bool ReadConfigU64Stable(const ConfigReadOps& ops, u32 offset, u32 max_attempts, u64* out)
{
    if (ops.generation == nullptr || ops.read32 == nullptr || out == nullptr)
        return false;
    for (u32 attempt = 0; attempt < max_attempts; ++attempt)
    {
        const u8 before = ops.generation(ops.ctx);
        const u32 lo = ops.read32(ops.ctx, offset);
        const u32 hi = ops.read32(ops.ctx, offset + 4u);
        const u8 after = ops.generation(ops.ctx);
        if (before == after)
        {
            *out = (static_cast<u64>(hi) << 32) | lo;
            return true;
        }
    }
    return false;
}

enum class CapacityChange : u8
{
    Unchanged,
    Grew,
    Shrank,
    Invalid, // zero (device going away / mid-reset) or all-ones (surprise removal)
};

/// Classify a re-read virtio-blk capacity against the registered one. Only
/// Grew / Shrank are applied to the block layer.
constexpr CapacityChange EvaluateCapacityChange(u64 registered, u64 reread)
{
    if (reread == 0u || reread == ~u64{0})
        return CapacityChange::Invalid;
    if (reread == registered)
        return CapacityChange::Unchanged;
    return reread > registered ? CapacityChange::Grew : CapacityChange::Shrank;
}

enum class ChunkWakeAction : u8
{
    Complete,
    SweepUsedRing,
    FinalSweepBeforeTimeout,
};

constexpr ChunkWakeAction EvaluateChunkWake(bool slot_done, bool deadline_expired)
{
    if (slot_done)
        return ChunkWakeAction::Complete;
    if (deadline_expired)
        return ChunkWakeAction::FinalSweepBeforeTimeout;
    return ChunkWakeAction::SweepUsedRing;
}

inline constexpr u16 kEvSyn = 0x00;
inline constexpr u16 kEvKey = 0x01;
inline constexpr u16 kEvLed = 0x11;

inline constexpr u16 kLedNumLock = 0x00;
inline constexpr u16 kLedCapsLock = 0x01;
inline constexpr u16 kLedScrollLock = 0x02;

inline constexpr u16 kKeyCapsLock = 58;
inline constexpr u16 kKeyNumLock = 69;
inline constexpr u16 kKeyScrollLock = 70;

inline constexpr u8 kLedBitNumLock = 1u << 0;
inline constexpr u8 kLedBitCapsLock = 1u << 1;
inline constexpr u8 kLedBitScrollLock = 1u << 2;
inline constexpr u8 kLedBitAllMask = kLedBitNumLock | kLedBitCapsLock | kLedBitScrollLock;

struct InputStatusEvent
{
    u16 type;
    u16 code;
    u32 value;
};
static_assert(sizeof(InputStatusEvent) == 8, "virtio-input statusq event record must be 8 bytes");

constexpr bool ApplyLockKeyToggle(u8 current_leds, u16 keycode, u32 key_value, u8* out_leds)
{
    if (out_leds == nullptr)
        return false;
    u8 bit = 0;
    switch (keycode)
    {
    case kKeyNumLock:
        bit = kLedBitNumLock;
        break;
    case kKeyCapsLock:
        bit = kLedBitCapsLock;
        break;
    case kKeyScrollLock:
        bit = kLedBitScrollLock;
        break;
    default:
        *out_leds = static_cast<u8>(current_leds & kLedBitAllMask);
        return false;
    }
    // Lock LEDs toggle strictly on initial key-press edge (value == 1), never
    // on release (0) or typematic autorepeat (2).
    u8 next = static_cast<u8>(current_leds & kLedBitAllMask);
    if (key_value == 1u)
        next = static_cast<u8>(next ^ bit);
    *out_leds = next;
    return true;
}

constexpr u32 BuildInputLedStatusBatch(u8 led_mask, InputStatusEvent out_events[4])
{
    if (out_events == nullptr)
        return 0;
    const u8 clean = static_cast<u8>(led_mask & kLedBitAllMask);
    out_events[0] = {kEvLed, kLedNumLock, (clean & kLedBitNumLock) != 0 ? 1u : 0u};
    out_events[1] = {kEvLed, kLedCapsLock, (clean & kLedBitCapsLock) != 0 ? 1u : 0u};
    out_events[2] = {kEvLed, kLedScrollLock, (clean & kLedBitScrollLock) != 0 ? 1u : 0u};
    out_events[3] = {kEvSyn, 0, 0};
    return 4;
}

inline constexpr u64 kBalloonMinFreeFrames = 4096;
inline constexpr u32 kBalloonMaxInflatedFrames = 64;
inline constexpr u32 kBalloonMaxStepPages = 32;

enum class BalloonAction : u8
{
    None,
    Inflate,
    Deflate,
};

struct BalloonStepPlan
{
    BalloonAction action;
    u32 step_pages;
    u32 clamped_target;
    u64 reserve_floor;
};

constexpr BalloonStepPlan ComputeBalloonStep(u32 target_pages, u32 current_pages, u64 free_frames, u64 total_frames)
{
    const u64 quarter_total = total_frames / 4;
    const u64 reserve_floor = (quarter_total > kBalloonMinFreeFrames) ? quarter_total : kBalloonMinFreeFrames;
    const u64 max_by_total = (quarter_total < kBalloonMaxInflatedFrames) ? quarter_total : kBalloonMaxInflatedFrames;
    const u32 hard_cap = static_cast<u32>(max_by_total);

    const u32 bounded_current = (current_pages > hard_cap) ? hard_cap : current_pages;

    // If free memory has fallen below the reserve floor while the balloon holds
    // pages, force a protective deflate back toward the reserve floor even if
    // the host target is still high.
    if (free_frames < reserve_floor && bounded_current > 0)
    {
        const u64 deficit = reserve_floor - free_frames;
        const u32 reclaim = (deficit >= bounded_current) ? bounded_current : static_cast<u32>(deficit);
        const u32 step = (reclaim > kBalloonMaxStepPages) ? kBalloonMaxStepPages : reclaim;
        return {
            .action = BalloonAction::Deflate,
            .step_pages = step,
            .clamped_target = bounded_current - reclaim,
            .reserve_floor = reserve_floor,
        };
    }

    u32 desired = (target_pages > hard_cap) ? hard_cap : target_pages;
    if (desired > bounded_current)
    {
        const u64 headroom = (free_frames > reserve_floor) ? (free_frames - reserve_floor) : 0;
        const u32 wanted_add = desired - bounded_current;
        const u32 allowed_add = (headroom < wanted_add) ? static_cast<u32>(headroom) : wanted_add;
        if (allowed_add == 0)
        {
            return {
                .action = BalloonAction::None,
                .step_pages = 0,
                .clamped_target = bounded_current,
                .reserve_floor = reserve_floor,
            };
        }
        const u32 step = (allowed_add > kBalloonMaxStepPages) ? kBalloonMaxStepPages : allowed_add;
        return {
            .action = BalloonAction::Inflate,
            .step_pages = step,
            .clamped_target = bounded_current + allowed_add,
            .reserve_floor = reserve_floor,
        };
    }

    if (desired < bounded_current)
    {
        const u32 release = bounded_current - desired;
        const u32 step = (release > kBalloonMaxStepPages) ? kBalloonMaxStepPages : release;
        return {
            .action = BalloonAction::Deflate,
            .step_pages = step,
            .clamped_target = desired,
            .reserve_floor = reserve_floor,
        };
    }

    return {
        .action = BalloonAction::None,
        .step_pages = 0,
        .clamped_target = bounded_current,
        .reserve_floor = reserve_floor,
    };
}

// Multi-instance virtio-input slot table contract: allows up to 4 concurrent
// virtio-input PCI functions (e.g. simultaneous virtio-keyboard + virtio-tablet
// + virtio-mouse) to bind without colliding or cross-contaminating EV_ABS
// tablet baselines.
inline constexpr u32 kMaxVirtioInputDevices = 4;
inline constexpr u32 kInvalidVirtioInputSlot = 0xFFFFFFFFu;

struct InputDeviceSlot
{
    bool up;
    bool stsq_up;
    pci::DeviceAddress addr;
    bool abs_seen_x;
    bool abs_seen_y;
    i32 last_abs_x;
    i32 last_abs_y;
    i32 ptr_dx;
    i32 ptr_dy;
    i32 ptr_dz;
    u8 ptr_buttons;
    bool ptr_dirty;
    u8 last_led_mask;
    u32 status_batches_sent;
};

struct InputMultiDeviceTable
{
    InputDeviceSlot slots[kMaxVirtioInputDevices];
    u32 count;
    u8 led_mask;
};

constexpr bool SameBdf(pci::DeviceAddress a, pci::DeviceAddress b)
{
    return a.bus == b.bus && a.device == b.device && a.function == b.function;
}

constexpr u32 AcquireInputSlot(InputMultiDeviceTable* table, pci::DeviceAddress addr, bool stsq_up)
{
    if (table == nullptr)
        return kInvalidVirtioInputSlot;
    for (u32 i = 0; i < kMaxVirtioInputDevices; ++i)
    {
        if (table->slots[i].up && SameBdf(table->slots[i].addr, addr))
            return kInvalidVirtioInputSlot;
    }
    for (u32 i = 0; i < kMaxVirtioInputDevices; ++i)
    {
        if (!table->slots[i].up)
        {
            table->slots[i] = {};
            table->slots[i].up = true;
            table->slots[i].stsq_up = stsq_up;
            table->slots[i].addr = addr;
            table->slots[i].last_led_mask = table->led_mask;
            ++table->count;
            return i;
        }
    }
    return kInvalidVirtioInputSlot;
}

constexpr void AccumulateInputAbs(InputDeviceSlot* slot, u16 axis_code, i32 value)
{
    if (slot == nullptr || !slot->up)
        return;
    if (axis_code == 0x00) // ABS_X
    {
        if (slot->abs_seen_x)
        {
            slot->ptr_dx = input::ClampToI32(static_cast<i64>(slot->ptr_dx) + value - slot->last_abs_x);
            slot->ptr_dirty = true;
        }
        else
        {
            slot->abs_seen_x = true;
        }
        slot->last_abs_x = value;
    }
    else if (axis_code == 0x01) // ABS_Y
    {
        if (slot->abs_seen_y)
        {
            slot->ptr_dy = input::ClampToI32(static_cast<i64>(slot->ptr_dy) + value - slot->last_abs_y);
            slot->ptr_dirty = true;
        }
        else
        {
            slot->abs_seen_y = true;
        }
        slot->last_abs_y = value;
    }
}

constexpr u32 BroadcastInputLeds(InputMultiDeviceTable* table, u8 led_mask)
{
    if (table == nullptr)
        return 0;
    const u8 clean = static_cast<u8>(led_mask & kLedBitAllMask);
    table->led_mask = clean;
    u32 delivered = 0;
    for (u32 i = 0; i < kMaxVirtioInputDevices; ++i)
    {
        if (table->slots[i].up && table->slots[i].stsq_up)
        {
            table->slots[i].last_led_mask = clean;
            ++table->slots[i].status_batches_sent;
            ++delivered;
        }
    }
    return delivered;
}

// Translate a raw byte from virtio-console receiveq (`VirtioConsolePollByte`)
// into a kernel KeyEvent code (`drivers::input::KeyCode` / printable ASCII).
// Returns true when `byte` maps to an injectable key event, false for non-key
// control bytes (e.g. bare LF immediately after CR or NUL).
constexpr bool TranslateConsoleRxByte(u8 byte, u16* out_keycode)
{
    if (out_keycode == nullptr)
        return false;
    if (byte >= 0x20 && byte <= 0x7E)
    {
        *out_keycode = static_cast<u16>(byte);
        return true;
    }
    switch (byte)
    {
    case '\r':
    case '\n':
        *out_keycode = 0x0A; // kKeyEnter
        return true;
    case '\b':
    case 0x7F:
        *out_keycode = 0x08; // kKeyBackspace
        return true;
    case '\t':
        *out_keycode = 0x09; // kKeyTab
        return true;
    case 0x1B:
        *out_keycode = 0x1B; // kKeyEsc
        return true;
    default:
        *out_keycode = 0;
        return false;
    }
}

} // namespace virtio_irq_contract

} // namespace duetos::drivers::virtio
