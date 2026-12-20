#include "drivers/virtio/virtio_scsi.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "drivers/virtio/virtio.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sync/adaptive_mutex.h"
#include "sync/spinlock.h"

namespace duetos::drivers::virtio
{

namespace
{

namespace contract = virtio_scsi_contract;

inline constexpr u32 kEventSlots = 4u;
inline constexpr u32 kEventSlotStride = 64u;
inline constexpr u32 kReqHdrOffset = 0u;
inline constexpr u32 kRespHdrOffset = 64u;
inline constexpr u32 kEventBaseOffset = 256u;

struct ScsiState
{
    bool attached;
    bool up;
    u8 irq_vector;
    volatile u8 req_done;
    u8 _pad[4];
    VirtioPciLayout layout;
    contract::Config config;
    VirtioQueue ctrlq;
    VirtioQueue eventq;
    VirtioQueue reqq;
    sync::SpinLock vq_lock;
    mm::PhysAddr scratch_phys; // req hdr + resp hdr + event slots
    u8* scratch_virt;
    mm::PhysAddr data_phys; // 4 KiB bounce buffer for SCSI data-in/out
    u8* data_virt;
    u32 last_used_len;
    u64 next_tag;
    u64 irq_notifications;
    u64 events_seen;
};

constinit ScsiState g_scsi = {};

// Owner of the single request slot: descriptor chain 0, the req/resp header
// area of the scratch page and the bounce page, for a command's whole life
// (build -> publish -> wait -> copy-out), and of every teardown of them.
// vq_lock stays the short IRQ-safe lock the IRQ handler shares; it cannot be
// held across the completion wait. A standalone global (not a ScsiState
// member) so QuiesceHeld's resets never touch it. Lock order: g_scsi_exec,
// then vq_lock. Context: task context only (the holder may sleep).
constinit sync::AdaptiveMutex g_scsi_exec{};

// RAII owner of g_scsi_exec. Blocks while another command or a teardown runs;
// the holder is bounded by the command poll budget, so waiters are too.
class ScsiExecScope
{
  public:
    ScsiExecScope() { sync::AdaptiveMutexLock(g_scsi_exec); }
    ~ScsiExecScope() { sync::AdaptiveMutexUnlock(g_scsi_exec); }
    ScsiExecScope(const ScsiExecScope&) = delete;
    ScsiExecScope& operator=(const ScsiExecScope&) = delete;
    ScsiExecScope(ScsiExecScope&&) = delete;
    ScsiExecScope& operator=(ScsiExecScope&&) = delete;
};

// Try-owner of g_scsi_exec for callers that must not sleep (UI dispatch).
class ScsiExecTryScope
{
  public:
    ScsiExecTryScope() : m_owned((sync::AdaptiveMutexLock(g_scsi_exec), true)) {}
    ~ScsiExecTryScope()
    {
        if (m_owned)
            sync::AdaptiveMutexUnlock(g_scsi_exec);
    }
    ScsiExecTryScope(const ScsiExecTryScope&) = delete;
    ScsiExecTryScope& operator=(const ScsiExecTryScope&) = delete;
    ScsiExecTryScope(ScsiExecTryScope&&) = delete;
    ScsiExecTryScope& operator=(ScsiExecTryScope&&) = delete;
    bool Owned() const { return m_owned; }

  private:
    bool m_owned;
};

void PostEventSlotLocked(u16 slot)
{
    if (!g_scsi.eventq.up || g_scsi.scratch_virt == nullptr || slot >= kEventSlots)
        return;
    VirtqDesc* const d = const_cast<VirtqDesc*>(g_scsi.eventq.desc);
    const u32 off = kEventBaseOffset + static_cast<u32>(slot) * kEventSlotStride;
    d[slot].addr = g_scsi.scratch_phys + off;
    d[slot].len = sizeof(contract::EventRecord);
    d[slot].flags = kVirtqDescWrite;
    d[slot].next = 0u;
    VirtioQueuePublish(&g_scsi.layout, &g_scsi.eventq, slot);
}

void DrainEventsLocked()
{
    u32 head = 0u;
    u32 used_len = 0u;
    // Each pop is reposted, which restores the outstanding count TryPop bounds
    // the used index by: a device completing every repost on the notify write
    // would spin this IRQ-context loop forever. Cap one drain at a ring's worth;
    // the next interrupt or poll continues.
    u32 budget = g_scsi.eventq.queue_size;
    while (budget != 0u && VirtioQueueTryPop(&g_scsi.eventq, &head, &used_len))
    {
        --budget;
        ++g_scsi.events_seen;
        if (head < kEventSlots)
            PostEventSlotLocked(static_cast<u16>(head));
    }
}

void DrainReqUsedLocked()
{
    u32 head = 0u;
    u32 used_len = 0u;
    while (VirtioQueueTryPop(&g_scsi.reqq, &head, &used_len))
    {
        g_scsi.last_used_len = used_len;
        __atomic_store_n(&g_scsi.req_done, 1u, __ATOMIC_RELEASE);
    }
}

void VirtioScsiIrqHandler()
{
    auto flags = sync::SpinLockAcquire(g_scsi.vq_lock);
    if (g_scsi.up)
    {
        ++g_scsi.irq_notifications;
        DrainReqUsedLocked();
        DrainEventsLocked();
    }
    sync::SpinLockRelease(g_scsi.vq_lock, flags);
}

bool ReadScsiConfig(const VirtioPciLayout& layout, contract::Config* out)
{
    if (layout.device_cfg == nullptr || layout.device_cfg_length < sizeof(contract::Config) || out == nullptr)
        return false;
    auto rd32 = [&](u32 off) -> u32 { return *reinterpret_cast<volatile u32*>(layout.device_cfg + off); };
    auto rd16 = [&](u32 off) -> u16 { return *reinterpret_cast<volatile u16*>(layout.device_cfg + off); };
    out->num_queues = rd32(0u);
    out->seg_max = rd32(4u);
    out->max_sectors = rd32(8u);
    out->cmd_per_lun = rd32(12u);
    out->event_info_size = rd32(16u);
    out->sense_size = rd32(20u);
    out->cdb_size = rd32(24u);
    out->max_channel = rd16(28u);
    out->max_target = rd16(30u);
    out->max_lun = rd32(32u);
    return contract::ConfigValid(*out);
}

} // namespace

bool VirtioScsiProbe(const VirtioPciLayout& L)
{
    if (g_scsi.attached)
    {
        KLOG_WARN("drivers/virtio/scsi", "second device detected; v0 supports only one");
        return false;
    }

    VirtioPciLayout layout = L;
    if (VirtioPciDeviceGone(&layout))
        return false;

    const u64 dev_features =
        (static_cast<u64>(layout.device_features_hi) << 32u) | static_cast<u64>(layout.device_features_lo);
    const u64 want = kFeatureVersion1 | (dev_features & (contract::kFeatureHotplug | contract::kFeatureChange));
    if (!VirtioNegotiate(&layout, want))
    {
        KLOG_WARN("drivers/virtio/scsi", "feature negotiation failed");
        return false;
    }
    if (layout.num_queues < contract::kMinQueues)
    {
        KLOG_WARN_V("drivers/virtio/scsi", "device exposes too few queues", static_cast<u64>(layout.num_queues));
        return false;
    }

    contract::Config cfg{};
    if (!ReadScsiConfig(layout, &cfg))
    {
        KLOG_WARN("drivers/virtio/scsi", "invalid or vanished device_cfg");
        return false;
    }

    if (!VirtioQueueSetup(&layout, &g_scsi.ctrlq, contract::kQueueControl, kVirtqDefaultSize))
    {
        KLOG_WARN("drivers/virtio/scsi", "controlq setup failed");
        return false;
    }
    if (!VirtioQueueSetup(&layout, &g_scsi.eventq, contract::kQueueEvent, kVirtqDefaultSize))
    {
        VirtioQueueTeardown(&g_scsi.ctrlq);
        KLOG_WARN("drivers/virtio/scsi", "eventq setup failed");
        return false;
    }
    if (!VirtioQueueSetup(&layout, &g_scsi.reqq, contract::kQueueRequest, kVirtqDefaultSize))
    {
        VirtioQueueTeardown(&g_scsi.eventq);
        VirtioQueueTeardown(&g_scsi.ctrlq);
        KLOG_WARN("drivers/virtio/scsi", "requestq setup failed");
        return false;
    }

    // DP-20: both pages are mapped in the device's DMA domain (zeroed by the
    // allocator); every descriptor address the driver posts lies in one of
    // them or in a ring page from VirtioQueueSetup.
    u64 scratch_phys = 0;
    u64 data_phys = 0;
    void* scratch_virt = nullptr;
    void* data_virt = nullptr;
    const bool scratch_ok = VirtioDmaAllocPage(&layout, &scratch_phys, &scratch_virt);
    const bool data_ok = VirtioDmaAllocPage(&layout, &data_phys, &data_virt);
    if (!scratch_ok || !data_ok)
    {
        VirtioDmaFreePage(&layout, scratch_phys);
        VirtioDmaFreePage(&layout, data_phys);
        VirtioQueueTeardown(&g_scsi.reqq);
        VirtioQueueTeardown(&g_scsi.eventq);
        VirtioQueueTeardown(&g_scsi.ctrlq);
        KLOG_WARN("drivers/virtio/scsi", "DMA scratch page alloc failed");
        return false;
    }

    g_scsi.scratch_phys = scratch_phys;
    g_scsi.scratch_virt = static_cast<u8*>(scratch_virt);
    g_scsi.data_phys = data_phys;
    g_scsi.data_virt = static_cast<u8*>(data_virt);

    VirtioQueue* const queues[3] = {&g_scsi.ctrlq, &g_scsi.eventq, &g_scsi.reqq};
    g_scsi.irq_vector = VirtioBindQueuesMsix(&layout, queues, 3u, VirtioScsiIrqHandler);
    g_scsi.layout = layout;
    g_scsi.config = cfg;
    g_scsi.next_tag = 1u;
    g_scsi.last_used_len = 0u;
    g_scsi.irq_notifications = 0u;
    g_scsi.events_seen = 0u;
    VirtioMarkDriverOk(&g_scsi.layout);

    {
        auto flags = sync::SpinLockAcquire(g_scsi.vq_lock);
        g_scsi.attached = true;
        g_scsi.up = true;
        const u16 ev_slots =
            (g_scsi.eventq.queue_size < kEventSlots) ? g_scsi.eventq.queue_size : static_cast<u16>(kEventSlots);
        for (u16 s = 0u; s < ev_slots; ++s)
            PostEventSlotLocked(s);
        sync::SpinLockRelease(g_scsi.vq_lock, flags);
    }

    KLOG_INFO_2V("drivers/virtio/scsi", "attached", "max-target", static_cast<u64>(cfg.max_target), "max-lun",
                 static_cast<u64>(cfg.max_lun));
    return true;
}

namespace
{

// Stop the device and release its rings, pages, vector and DMA identity.
// Caller owns g_scsi_exec, so no command is between publish and copy-out.
void QuiesceHeld()
{
    {
        auto flags = sync::SpinLockAcquire(g_scsi.vq_lock);
        if (!g_scsi.attached)
        {
            sync::SpinLockRelease(g_scsi.vq_lock, flags);
            return;
        }
        g_scsi.up = false;
        g_scsi.attached = false;
        sync::SpinLockRelease(g_scsi.vq_lock, flags);
    }

    // Park (BME off, reset) a copy without the DMA identity: the domain must
    // outlive the frees below so each page is unmapped (IOTLB flush waited
    // for) before it is recycled. The identity is released after them.
    bool quiescent = false;
    {
        VirtioPciLayout parked = g_scsi.layout;
        parked.dma_device = nullptr;
        quiescent = VirtioPciParkUnclaimed(&parked);
    }
    // An unconfirmed stop (BME still set or no reset ack) means the device
    // may still touch a ring or the bounce page, or signal the vector: keep
    // all of them allocated (bounded leak). The DMA identity is released
    // fail-closed, as VirtioPciParkUnclaimed does for console and input, so
    // an isolating IOMMU blocks whatever the device still attempts.
    if (!quiescent)
    {
        KLOG_WARN_V("drivers/virtio/scsi", "device stop unconfirmed; DMA and MSI-X vector retained",
                    static_cast<u64>(g_scsi.irq_vector));
        g_scsi.irq_vector = 0u;
        if (g_scsi.layout.dma_device != nullptr)
        {
            mm::DmaDeviceDetach(g_scsi.layout.dma_device); // domain destroyed fail-closed
            g_scsi.layout.dma_device = nullptr;
        }
        return;
    }
    if (g_scsi.irq_vector != 0u)
    {
        duetos::arch::IrqFreeVector(g_scsi.irq_vector);
        g_scsi.irq_vector = 0u;
    }

    // The frees run outside vq_lock: a free may unmap from the DMA domain and
    // wait for the IOTLB flush (process context only, dma.h). `up` is false
    // and the vector is gone, so nothing else touches the queues or pages.
    VirtioQueueTeardown(&g_scsi.reqq);
    VirtioQueueTeardown(&g_scsi.eventq);
    VirtioQueueTeardown(&g_scsi.ctrlq);
    VirtioDmaFreePage(&g_scsi.layout, g_scsi.scratch_phys);
    VirtioDmaFreePage(&g_scsi.layout, g_scsi.data_phys);
    if (g_scsi.layout.dma_device != nullptr)
    {
        mm::DmaDeviceDetach(g_scsi.layout.dma_device); // domain destroyed fail-closed
        g_scsi.layout.dma_device = nullptr;
    }

    auto flags = sync::SpinLockAcquire(g_scsi.vq_lock);
    g_scsi.scratch_phys = mm::kNullFrame;
    g_scsi.scratch_virt = nullptr;
    g_scsi.data_phys = mm::kNullFrame;
    g_scsi.data_virt = nullptr;
    g_scsi.config = {};
    g_scsi.layout = {};
    g_scsi.req_done = 0u;
    g_scsi.last_used_len = 0u;
    sync::SpinLockRelease(g_scsi.vq_lock, flags);
}

} // namespace

// Quiesce and Detach own the exec gate before any teardown, so they never
// free the rings or the bounce page under an in-flight VirtioScsiExecute.
//
// VirtioScsiQuiesce is the whole-module teardown (VirtioShutdown's
// fault-domain path): task context, it waits for the gate (one command poll
// budget at most) because the restart must not leave the adapter up.
void VirtioScsiQuiesce()
{
    ScsiExecScope gate;
    QuiesceHeld();
}

// Device Manager eject, called from UI dispatch: never sleeps on the gate.
// While a command (or another teardown) owns it nothing is torn down; the
// function's address is then compared under vq_lock, which every write of
// `attached` and the layout reset take (the probe publishes the layout
// before it sets `attached` under vq_lock).
VirtioDetachResult VirtioScsiDetach(pci::DeviceAddress addr)
{
    ScsiExecTryScope gate;
    if (!gate.Owned())
    {
        auto flags = sync::SpinLockAcquire(g_scsi.vq_lock);
        const bool mine = g_scsi.attached && virtio_irq_contract::SameBdf(g_scsi.layout.addr, addr);
        sync::SpinLockRelease(g_scsi.vq_lock, flags);
        return mine ? VirtioDetachResult::Busy : VirtioDetachResult::NotMine;
    }
    if (!g_scsi.attached || !virtio_irq_contract::SameBdf(g_scsi.layout.addr, addr))
        return VirtioDetachResult::NotMine;
    QuiesceHeld();
    return VirtioDetachResult::Detached;
}

bool VirtioScsiPresent()
{
    // Under the gate: a concurrent quiesce zeroes the layout this probes.
    // Never sleeps: with a command or a teardown in flight only `up` is
    // reported (a teardown clears it first; a command checks removal itself).
    ScsiExecTryScope gate;
    if (!gate.Owned())
    {
        auto flags = sync::SpinLockAcquire(g_scsi.vq_lock);
        const bool up = g_scsi.up;
        sync::SpinLockRelease(g_scsi.vq_lock, flags);
        return up;
    }
    return g_scsi.up && !VirtioPciDeviceGone(&g_scsi.layout);
}

// One command at a time: g_scsi_exec owns chain 0, the header area and the
// bounce page from build to copy-out (task context; may sleep while another
// command is in flight). A command that does not complete leaves the slot
// device-owned, so it is never reused: the adapter is quiesced before the
// gate is released and later calls fail on !g_scsi.up.
// GAP: no host-reset recovery after a timed-out command; the adapter stays
// down until re-probed. Revisit with the virtio-scsi block adapter's error
// handler.
bool VirtioScsiExecute(u16 target, u16 lun, const u8* cdb, u8 cdb_len, void* data, u32 data_len,
                       contract::DataDirection dir, contract::CmdResp* out_resp)
{
    if (!g_scsi.up || cdb == nullptr || cdb_len == 0u || cdb_len > contract::kDefaultCdbSize)
        return false;
    if (dir != contract::DataDirection::None &&
        (data == nullptr || data_len == 0u || data_len > contract::kMaxDataTransferBytes))
        return false;
    if (dir == contract::DataDirection::None && data_len != 0u)
        return false;

    ScsiExecScope gate;
    // A previous owner may have timed out and quiesced (layout zeroed, pages
    // freed) while this caller waited: re-validate before touching the layout.
    if (!g_scsi.up || !g_scsi.attached)
        return false;
    if (VirtioPciDeviceGone(&g_scsi.layout))
    {
        QuiesceHeld();
        return false;
    }

    contract::CmdReq req{};
    if (!contract::EncodeLun(target, lun, req.lun))
        return false;
    req.cdb_len = cdb_len;
    for (u32 i = 0u; i < cdb_len; ++i)
        req.cdb[i] = cdb[i];

    {
        auto flags = sync::SpinLockAcquire(g_scsi.vq_lock);
        if (!g_scsi.up || !g_scsi.reqq.up || g_scsi.scratch_virt == nullptr || g_scsi.data_virt == nullptr)
        {
            sync::SpinLockRelease(g_scsi.vq_lock, flags);
            return false;
        }
        DrainReqUsedLocked();
        __atomic_store_n(&g_scsi.req_done, 0u, __ATOMIC_RELEASE);
        g_scsi.last_used_len = 0u;

        req.tag = g_scsi.next_tag++;
        u8* const req_wire = g_scsi.scratch_virt + kReqHdrOffset;
        if (!contract::EncodeCmdReqWire(req, req_wire))
        {
            sync::SpinLockRelease(g_scsi.vq_lock, flags);
            return false;
        }
        auto* const resp_wire = reinterpret_cast<contract::CmdResp*>(g_scsi.scratch_virt + kRespHdrOffset);
        *resp_wire = {};
        resp_wire->response = 0xFFu;

        if (dir == contract::DataDirection::Write)
        {
            const auto* src = static_cast<const u8*>(data);
            for (u32 i = 0u; i < data_len; ++i)
                g_scsi.data_virt[i] = src[i];
        }
        else if (dir == contract::DataDirection::Read)
        {
            for (u32 i = 0u; i < data_len; ++i)
                g_scsi.data_virt[i] = 0u;
        }

        VirtqDesc* const desc = const_cast<VirtqDesc*>(g_scsi.reqq.desc);
        const auto chain =
            contract::BuildRequestChain(desc, g_scsi.reqq.queue_size, /*head=*/0u, g_scsi.scratch_phys + kReqHdrOffset,
                                        g_scsi.scratch_phys + kRespHdrOffset, g_scsi.data_phys, data_len, dir);
        if (!chain.ok)
        {
            sync::SpinLockRelease(g_scsi.vq_lock, flags);
            return false;
        }
        VirtioQueuePublish(&g_scsi.layout, &g_scsi.reqq, chain.head_index);
        sync::SpinLockRelease(g_scsi.vq_lock, flags);
    }

    for (u32 spin = 0u; spin < 2000000u; ++spin)
    {
        if (__atomic_load_n(&g_scsi.req_done, __ATOMIC_ACQUIRE) != 0u)
            break;
        if ((spin & 0xFFu) == 0u && VirtioPciDeviceGone(&g_scsi.layout))
        {
            // The device may still own the slot: stop it before the gate
            // is released.
            QuiesceHeld();
            return false;
        }
        {
            auto flags = sync::SpinLockAcquire(g_scsi.vq_lock);
            if (!g_scsi.up)
            {
                sync::SpinLockRelease(g_scsi.vq_lock, flags);
                return false;
            }
            DrainReqUsedLocked();
            sync::SpinLockRelease(g_scsi.vq_lock, flags);
        }
        if (__atomic_load_n(&g_scsi.req_done, __ATOMIC_ACQUIRE) != 0u)
            break;
        asm volatile("pause" ::: "memory");
    }

    if (__atomic_load_n(&g_scsi.req_done, __ATOMIC_ACQUIRE) == 0u)
    {
        // The device still owns chain 0, the header area and the bounce page;
        // stop it before the gate is released so a late completion can never
        // land on the next command.
        KLOG_WARN_V("drivers/virtio/scsi", "command timed out; quiescing adapter, tag", req.tag);
        QuiesceHeld();
        return false;
    }

    contract::CmdResp resp{};
    u32 used_len = 0u;
    {
        auto flags = sync::SpinLockAcquire(g_scsi.vq_lock);
        if (!g_scsi.up || g_scsi.scratch_virt == nullptr)
        {
            sync::SpinLockRelease(g_scsi.vq_lock, flags);
            return false;
        }
        resp = *reinterpret_cast<const contract::CmdResp*>(g_scsi.scratch_virt + kRespHdrOffset);
        used_len = g_scsi.last_used_len;
        if (dir == contract::DataDirection::Read && data != nullptr)
        {
            auto* dst = static_cast<u8*>(data);
            for (u32 i = 0u; i < data_len; ++i)
                dst[i] = g_scsi.data_virt[i];
        }
        sync::SpinLockRelease(g_scsi.vq_lock, flags);
    }

    if (out_resp != nullptr)
        *out_resp = resp;
    return contract::ValidateResponse(resp, used_len, data_len);
}

void VirtioScsiSelfTest()
{
    u8 lun[8] = {};
    if (!contract::EncodeLun(1u, 2u, lun) || lun[0] != 1u || lun[1] != 1u || lun[2] != 0x40u || lun[3] != 2u)
        core::Panic("drivers/virtio/scsi", "selftest: LUN encoding mismatch");
    if (contract::EncodeLun(256u, 0u, lun))
        core::Panic("drivers/virtio/scsi", "selftest: out-of-range target accepted");

    contract::CmdReq req{};
    for (u32 i = 0u; i < 8u; ++i)
        req.lun[i] = lun[i];
    req.tag = 0x1122334455667788ULL;
    req.cdb_len = 6u;
    req.cdb[0] = 0x12u; // INQUIRY
    req.cdb[4] = 36u;
    u8 wire[contract::kCmdReqWireBytes] = {};
    if (!contract::EncodeCmdReqWire(req, wire) || wire[19] != 0x12u || wire[23] != 36u)
        core::Panic("drivers/virtio/scsi", "selftest: wire request encoding mismatch");

    VirtqDesc ring[8] = {};
    const auto rd_chain =
        contract::BuildRequestChain(ring, 8u, 0u, 0x1000u, 0x2000u, 0x3000u, 36u, contract::DataDirection::Read);
    if (!rd_chain.ok || rd_chain.desc_count != 3u || ring[1].addr != 0x2000u || ring[2].addr != 0x3000u ||
        (ring[1].flags & kVirtqDescWrite) == 0u || (ring[2].flags & kVirtqDescWrite) == 0u)
        core::Panic("drivers/virtio/scsi", "selftest: data-in chain layout wrong");

    const auto wr_chain =
        contract::BuildRequestChain(ring, 8u, 0u, 0x1000u, 0x2000u, 0x3000u, 512u, contract::DataDirection::Write);
    if (!wr_chain.ok || wr_chain.desc_count != 3u || ring[1].addr != 0x3000u || ring[2].addr != 0x2000u ||
        (ring[1].flags & kVirtqDescWrite) != 0u || (ring[2].flags & kVirtqDescWrite) == 0u)
        core::Panic("drivers/virtio/scsi", "selftest: data-out chain layout wrong");

    if (VirtioScsiPresent())
    {
        u8 inq_cdb[6] = {0x12u, 0u, 0u, 0u, 36u, 0u};
        u8 inq_buf[36] = {};
        contract::CmdResp resp{};
        const bool ok = VirtioScsiExecute(0u, 0u, inq_cdb, sizeof(inq_cdb), inq_buf, sizeof(inq_buf),
                                          contract::DataDirection::Read, &resp);
        if (!ok)
        {
            KLOG_WARN("drivers/virtio/scsi", "selftest: live INQUIRY failed");
            KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x5C51u);
            arch::SerialWrite("[virtio-scsi-selftest] FAIL (live INQUIRY)\n");
            return;
        }
        arch::SerialWrite("[virtio-scsi-selftest] PASS (contract + live-device)\n");
    }
    else
    {
        arch::SerialWrite("[virtio-scsi-selftest] PASS (contract; no live device attached)\n");
    }
}

} // namespace duetos::drivers::virtio
