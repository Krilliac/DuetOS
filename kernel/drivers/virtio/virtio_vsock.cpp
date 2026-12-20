#include "drivers/virtio/virtio_vsock.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "drivers/virtio/virtio.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "sync/spinlock.h"

namespace duetos::drivers::virtio
{

namespace
{

namespace contract = virtio_vsock_contract;

inline constexpr u32 kRxSlots = 2u;
inline constexpr u32 kRxSlotStride = 2048u; // 2 slots fit in one 4 KiB frame
inline constexpr u32 kRxSlotPayloadCap = kRxSlotStride - sizeof(contract::PacketHdr);
inline constexpr u32 kTxHdrOffset = 0u;
inline constexpr u32 kTxPayloadOffset = 64u;
inline constexpr u32 kEventOffset = 3072u;

struct VsockState
{
    bool attached;
    bool up;
    u8 irq_vector;
    volatile u8 tx_done;
    u8 _pad[4];
    u64 guest_cid;
    VirtioPciLayout layout;
    VirtioQueue rxq;
    VirtioQueue txq;
    VirtioQueue eventq;
    sync::SpinLock vq_lock;
    mm::PhysAddr rx_buf_phys;
    u8* rx_buf_virt;
    mm::PhysAddr tx_buf_phys; // tx header + tx payload + event record
    u8* tx_buf_virt;
    contract::StreamTable streams;
    u64 irq_notifications;
    u64 transport_resets;
};

constinit VsockState g_vsock = {};

void PostRxSlotLocked(u16 slot)
{
    if (!g_vsock.rxq.up || g_vsock.rx_buf_virt == nullptr || slot >= kRxSlots)
        return;
    VirtqDesc* const d = const_cast<VirtqDesc*>(g_vsock.rxq.desc);
    const u32 off = static_cast<u32>(slot) * kRxSlotStride;
    d[slot].addr = g_vsock.rx_buf_phys + off;
    d[slot].len = kRxSlotStride;
    d[slot].flags = kVirtqDescWrite;
    d[slot].next = 0u;
    VirtioQueuePublish(&g_vsock.layout, &g_vsock.rxq, slot);
}

void PostEventDescLocked()
{
    if (!g_vsock.eventq.up || g_vsock.tx_buf_virt == nullptr)
        return;
    VirtqDesc* const d = const_cast<VirtqDesc*>(g_vsock.eventq.desc);
    d[0].addr = g_vsock.tx_buf_phys + kEventOffset;
    d[0].len = sizeof(contract::EventRecord);
    d[0].flags = kVirtqDescWrite;
    d[0].next = 0u;
    VirtioQueuePublish(&g_vsock.layout, &g_vsock.eventq, 0u);
}

void DrainTxAndEventsLocked()
{
    u32 head = 0u;
    u32 used_len = 0u;
    while (VirtioQueueTryPop(&g_vsock.txq, &head, &used_len))
        __atomic_store_n(&g_vsock.tx_done, 1u, __ATOMIC_RELEASE);

    // Every event buffer is reposted below, so cap one drain at a ring's worth
    // (see the S13 note in VirtioQueueTryPop): a device completing each repost
    // synchronously must not hold this vq_lock/IRQ context forever.
    u32 event_budget = g_vsock.eventq.queue_size;
    while (event_budget != 0u && VirtioQueueTryPop(&g_vsock.eventq, &head, &used_len))
    {
        --event_budget;
        if (used_len >= sizeof(contract::EventRecord) && g_vsock.tx_buf_virt != nullptr)
        {
            const auto* ev = reinterpret_cast<const contract::EventRecord*>(g_vsock.tx_buf_virt + kEventOffset);
            if (ev->id == contract::kEventTransportReset)
            {
                contract::ResetAllStreams(&g_vsock.streams);
                ++g_vsock.transport_resets;
            }
        }
        PostEventDescLocked();
    }
}

void VirtioVsockIrqHandler()
{
    auto flags = sync::SpinLockAcquire(g_vsock.vq_lock);
    if (g_vsock.up)
    {
        ++g_vsock.irq_notifications;
        DrainTxAndEventsLocked();
    }
    sync::SpinLockRelease(g_vsock.vq_lock, flags);
}

u64 ReadGuestCid(const VirtioPciLayout& layout)
{
    if (layout.device_cfg == nullptr || layout.device_cfg_length < 8u)
        return 0u;
    const u32 lo = *reinterpret_cast<volatile u32*>(layout.device_cfg + 0u);
    const u32 hi = *reinterpret_cast<volatile u32*>(layout.device_cfg + 4u);
    return static_cast<u64>(lo) | (static_cast<u64>(hi) << 32u);
}

} // namespace

bool VirtioVsockProbe(const VirtioPciLayout& L)
{
    if (g_vsock.attached)
    {
        KLOG_WARN("drivers/virtio/vsock", "second device detected; v0 supports only one");
        return false;
    }

    VirtioPciLayout layout = L;
    if (VirtioPciDeviceGone(&layout))
        return false;

    const u64 dev_features =
        (static_cast<u64>(layout.device_features_hi) << 32u) | static_cast<u64>(layout.device_features_lo);
    const u64 want = kFeatureVersion1 | (dev_features & contract::kFeatureStream);
    if (!VirtioNegotiate(&layout, want))
    {
        KLOG_WARN("drivers/virtio/vsock", "feature negotiation failed");
        return false;
    }
    if (layout.num_queues < contract::kMinQueues)
    {
        KLOG_WARN_V("drivers/virtio/vsock", "device exposes too few queues", static_cast<u64>(layout.num_queues));
        return false;
    }

    const u64 cid = ReadGuestCid(layout);
    if (!contract::GuestCidValid(cid))
    {
        KLOG_WARN_V("drivers/virtio/vsock", "invalid guest CID", cid);
        return false;
    }

    if (!VirtioQueueSetup(&layout, &g_vsock.rxq, contract::kQueueRx, kVirtqDefaultSize))
    {
        KLOG_WARN("drivers/virtio/vsock", "rxq setup failed");
        return false;
    }
    if (!VirtioQueueSetup(&layout, &g_vsock.txq, contract::kQueueTx, kVirtqDefaultSize))
    {
        VirtioQueueTeardown(&g_vsock.rxq);
        KLOG_WARN("drivers/virtio/vsock", "txq setup failed");
        return false;
    }
    if (!VirtioQueueSetup(&layout, &g_vsock.eventq, contract::kQueueEvent, kVirtqDefaultSize))
    {
        VirtioQueueTeardown(&g_vsock.txq);
        VirtioQueueTeardown(&g_vsock.rxq);
        KLOG_WARN("drivers/virtio/vsock", "eventq setup failed");
        return false;
    }

    // Zeroed pages mapped in the function's DMA domain (VirtioPciProbe
    // attached it). On failure the fabric parks the layout, which destroys
    // the domain after these frees have unmapped everything.
    u64 rx_phys = mm::kNullFrame;
    u64 tx_phys = mm::kNullFrame;
    void* rx_virt = nullptr;
    void* tx_virt = nullptr;
    if (!VirtioDmaAllocPage(&layout, &rx_phys, &rx_virt) || !VirtioDmaAllocPage(&layout, &tx_phys, &tx_virt))
    {
        VirtioDmaFreePage(&layout, rx_phys);
        VirtioDmaFreePage(&layout, tx_phys);
        VirtioQueueTeardown(&g_vsock.eventq);
        VirtioQueueTeardown(&g_vsock.txq);
        VirtioQueueTeardown(&g_vsock.rxq);
        KLOG_WARN("drivers/virtio/vsock", "DMA buffer alloc failed");
        return false;
    }

    g_vsock.rx_buf_phys = rx_phys;
    g_vsock.rx_buf_virt = static_cast<u8*>(rx_virt);
    g_vsock.tx_buf_phys = tx_phys;
    g_vsock.tx_buf_virt = static_cast<u8*>(tx_virt);

    VirtioQueue* const queues[3] = {&g_vsock.rxq, &g_vsock.txq, &g_vsock.eventq};
    g_vsock.irq_vector = VirtioBindQueuesMsix(&layout, queues, 3u, VirtioVsockIrqHandler);
    g_vsock.layout = layout;
    g_vsock.guest_cid = cid;
    g_vsock.irq_notifications = 0u;
    g_vsock.transport_resets = 0u;
    contract::ResetAllStreams(&g_vsock.streams);
    VirtioMarkDriverOk(&g_vsock.layout);

    {
        auto flags = sync::SpinLockAcquire(g_vsock.vq_lock);
        g_vsock.attached = true;
        g_vsock.up = true;
        for (u16 s = 0u; s < kRxSlots; ++s)
            PostRxSlotLocked(s);
        PostEventDescLocked();
        sync::SpinLockRelease(g_vsock.vq_lock, flags);
    }

    KLOG_INFO_V("drivers/virtio/vsock", "attached; guest-cid", cid);
    return true;
}

void VirtioVsockQuiesce()
{
    {
        auto flags = sync::SpinLockAcquire(g_vsock.vq_lock);
        if (!g_vsock.attached)
        {
            sync::SpinLockRelease(g_vsock.vq_lock, flags);
            return;
        }
        g_vsock.up = false;
        g_vsock.attached = false;
        sync::SpinLockRelease(g_vsock.vq_lock, flags);
    }

    // Park the function (BME off + reset) but keep its DMA identity: the
    // parking helper would destroy the domain while the rings and buffers are
    // still mapped. They are unmapped first, then the domain goes.
    mm::DmaDevice* const dma_device = g_vsock.layout.dma_device;
    g_vsock.layout.dma_device = nullptr;
    const bool quiescent = VirtioPciParkUnclaimed(&g_vsock.layout);
    g_vsock.layout.dma_device = dma_device;
    // An unconfirmed stop (BME still set or no reset ack) means the device
    // may still write a ring or buffer, or signal the vector: keep all of
    // them allocated (bounded leak) and release only the DMA identity,
    // fail-closed, so an isolating IOMMU blocks whatever it still attempts.
    // The old device's stream table, CID and TX flag are reset all the same,
    // and the buffer pointers are forgotten (the pages are leaked, never
    // freed), so nothing outlives the device whatever gates on `up`.
    if (!quiescent)
    {
        KLOG_WARN_V("drivers/virtio/vsock", "device stop unconfirmed; DMA and MSI-X vector retained",
                    static_cast<u64>(g_vsock.irq_vector));
        g_vsock.irq_vector = 0u;
        if (dma_device != nullptr)
            mm::DmaDeviceDetach(dma_device); // domain destroyed fail-closed
        auto flags = sync::SpinLockAcquire(g_vsock.vq_lock);
        g_vsock.layout.dma_device = nullptr;
        g_vsock.rx_buf_phys = mm::kNullFrame;
        g_vsock.rx_buf_virt = nullptr;
        g_vsock.tx_buf_phys = mm::kNullFrame;
        g_vsock.tx_buf_virt = nullptr;
        contract::ResetAllStreams(&g_vsock.streams);
        g_vsock.guest_cid = 0u;
        g_vsock.tx_done = 0u;
        sync::SpinLockRelease(g_vsock.vq_lock, flags);
        return;
    }
    if (g_vsock.irq_vector != 0u)
    {
        duetos::arch::IrqFreeVector(g_vsock.irq_vector);
        g_vsock.irq_vector = 0u;
    }

    // DMA teardown runs without vq_lock: each unmap waits for the IOTLB flush
    // (process context). `up` is false and the vector is gone, so neither the
    // IRQ handler nor Send/PollRx (both re-check `up` under the lock) can
    // touch the queues or buffers any more.
    VirtioQueueTeardown(&g_vsock.eventq);
    VirtioQueueTeardown(&g_vsock.txq);
    VirtioQueueTeardown(&g_vsock.rxq);
    VirtioDmaFreePage(&g_vsock.layout, g_vsock.rx_buf_phys);
    VirtioDmaFreePage(&g_vsock.layout, g_vsock.tx_buf_phys);
    if (dma_device != nullptr)
        mm::DmaDeviceDetach(dma_device);

    auto flags = sync::SpinLockAcquire(g_vsock.vq_lock);
    g_vsock.rx_buf_phys = mm::kNullFrame;
    g_vsock.rx_buf_virt = nullptr;
    g_vsock.tx_buf_phys = mm::kNullFrame;
    g_vsock.tx_buf_virt = nullptr;
    contract::ResetAllStreams(&g_vsock.streams);
    g_vsock.guest_cid = 0u;
    g_vsock.tx_done = 0u;
    g_vsock.layout = {};
    sync::SpinLockRelease(g_vsock.vq_lock, flags);
}

bool VirtioVsockDetach(pci::DeviceAddress addr)
{
    if (!g_vsock.attached || !virtio_irq_contract::SameBdf(g_vsock.layout.addr, addr))
        return false;
    VirtioVsockQuiesce();
    return true;
}

bool VirtioVsockPresent()
{
    return g_vsock.up && !VirtioPciDeviceGone(&g_vsock.layout);
}

u64 VirtioVsockGuestCid()
{
    return g_vsock.up ? g_vsock.guest_cid : 0u;
}

bool VirtioVsockSendPacket(const contract::PacketHdr& hdr, const void* payload, u32 payload_len)
{
    if (!g_vsock.up || payload_len > contract::kMaxPayloadBytes || (payload_len > 0u && payload == nullptr))
        return false;
    if (VirtioPciDeviceGone(&g_vsock.layout))
    {
        g_vsock.up = false;
        return false;
    }

    {
        auto flags = sync::SpinLockAcquire(g_vsock.vq_lock);
        if (!g_vsock.up || !g_vsock.txq.up || g_vsock.tx_buf_virt == nullptr)
        {
            sync::SpinLockRelease(g_vsock.vq_lock, flags);
            return false;
        }
        DrainTxAndEventsLocked();
        __atomic_store_n(&g_vsock.tx_done, 0u, __ATOMIC_RELEASE);

        auto* const hdr_dst = reinterpret_cast<contract::PacketHdr*>(g_vsock.tx_buf_virt + kTxHdrOffset);
        *hdr_dst = hdr;
        hdr_dst->len = payload_len;
        if (payload_len > 0u)
        {
            const auto* src = static_cast<const u8*>(payload);
            u8* const dst = g_vsock.tx_buf_virt + kTxPayloadOffset;
            for (u32 i = 0u; i < payload_len; ++i)
                dst[i] = src[i];
        }

        VirtqDesc* const desc = const_cast<VirtqDesc*>(g_vsock.txq.desc);
        const auto chain =
            contract::BuildTxChain(desc, g_vsock.txq.queue_size, /*head=*/0u, g_vsock.tx_buf_phys + kTxHdrOffset,
                                   g_vsock.tx_buf_phys + kTxPayloadOffset, payload_len);
        if (!chain.ok)
        {
            sync::SpinLockRelease(g_vsock.vq_lock, flags);
            return false;
        }
        VirtioQueuePublish(&g_vsock.layout, &g_vsock.txq, chain.head_index);
        sync::SpinLockRelease(g_vsock.vq_lock, flags);
    }

    for (u32 spin = 0u; spin < 2000000u; ++spin)
    {
        if (__atomic_load_n(&g_vsock.tx_done, __ATOMIC_ACQUIRE) != 0u)
            return true;
        if ((spin & 0xFFu) == 0u && VirtioPciDeviceGone(&g_vsock.layout))
        {
            g_vsock.up = false;
            return false;
        }
        {
            auto flags = sync::SpinLockAcquire(g_vsock.vq_lock);
            if (!g_vsock.up)
            {
                sync::SpinLockRelease(g_vsock.vq_lock, flags);
                return false;
            }
            DrainTxAndEventsLocked();
            sync::SpinLockRelease(g_vsock.vq_lock, flags);
        }
        if (__atomic_load_n(&g_vsock.tx_done, __ATOMIC_ACQUIRE) != 0u)
            return true;
        asm volatile("pause" ::: "memory");
    }
    KLOG_WARN("drivers/virtio/vsock", "TX completion timed out");
    return false;
}

bool VirtioVsockPollRx(contract::PacketHdr* out_hdr, void* out_payload, u32 payload_cap, u32* out_payload_len)
{
    if (!g_vsock.up || out_hdr == nullptr)
        return false;
    if (VirtioPciDeviceGone(&g_vsock.layout))
    {
        g_vsock.up = false;
        return false;
    }

    auto flags = sync::SpinLockAcquire(g_vsock.vq_lock);
    if (!g_vsock.up || !g_vsock.rxq.up || g_vsock.rx_buf_virt == nullptr)
    {
        sync::SpinLockRelease(g_vsock.vq_lock, flags);
        return false;
    }
    DrainTxAndEventsLocked();

    u32 head = 0u;
    u32 used_len = 0u;
    if (!VirtioQueueTryPop(&g_vsock.rxq, &head, &used_len))
    {
        sync::SpinLockRelease(g_vsock.vq_lock, flags);
        return false;
    }

    bool valid = false;
    if (head < kRxSlots)
    {
        const u8* const slot_base = g_vsock.rx_buf_virt + head * kRxSlotStride;
        contract::PacketHdr hdr{};
        auto* const hdr_bytes = reinterpret_cast<u8*>(&hdr);
        for (u32 i = 0u; i < sizeof(contract::PacketHdr); ++i)
            hdr_bytes[i] = slot_base[i];

        if (contract::ValidateRxPacket(hdr, used_len, kRxSlotPayloadCap))
        {
            *out_hdr = hdr;
            const u32 copy_len = (hdr.len <= payload_cap) ? hdr.len : payload_cap;
            if (out_payload != nullptr && copy_len > 0u)
            {
                auto* const dst = static_cast<u8*>(out_payload);
                const u8* const src = slot_base + sizeof(contract::PacketHdr);
                for (u32 i = 0u; i < copy_len; ++i)
                    dst[i] = src[i];
            }
            if (out_payload_len != nullptr)
                *out_payload_len = copy_len;
            (void)contract::ApplyControlPacket(&g_vsock.streams, hdr);
            valid = true;
        }
        PostRxSlotLocked(static_cast<u16>(head));
    }

    sync::SpinLockRelease(g_vsock.vq_lock, flags);
    return valid;
}

void VirtioVsockSelfTest()
{
    if (contract::GuestCidValid(contract::kCidHost) || !contract::GuestCidValid(3ULL) ||
        contract::GuestCidValid(contract::kCidInvalid))
        core::Panic("drivers/virtio/vsock", "selftest: guest CID validation wrong");

    contract::PacketHdr hdr{};
    hdr.SetSrcCid(3ULL);
    hdr.SetDstCid(contract::kCidHost);
    hdr.src_port = 1024u;
    hdr.dst_port = 5555u;
    hdr.type = contract::kTypeStream;
    hdr.op = contract::kOpRw;
    hdr.len = 16u;
    if (hdr.SrcCid() != 3ULL || hdr.DstCid() != contract::kCidHost ||
        !contract::ValidateRxPacket(hdr, sizeof(contract::PacketHdr) + 16u, contract::kMaxPayloadBytes))
        core::Panic("drivers/virtio/vsock", "selftest: valid RW packet rejected");
    if (contract::ValidateRxPacket(hdr, sizeof(contract::PacketHdr) + 4u, contract::kMaxPayloadBytes))
        core::Panic("drivers/virtio/vsock", "selftest: truncated RW packet accepted");

    VirtqDesc ring[4] = {};
    const auto chain = contract::BuildTxChain(ring, 4u, 0u, 0x1000u, 0x2000u, 16u);
    if (!chain.ok || chain.desc_count != 2u || ring[0].len != 44u || ring[1].len != 16u)
        core::Panic("drivers/virtio/vsock", "selftest: TX chain builder wrong");

    if (contract::ComputeCreditFree(4096u, 1000u, 250u) != 3346u ||
        contract::ComputeCreditFree(4096u, 5000u, 100u) != 0u)
        core::Panic("drivers/virtio/vsock", "selftest: credit calculation wrong");

    if (VirtioVsockPresent())
    {
        arch::SerialWrite("[virtio-vsock-selftest] PASS (contract + live-device cid=");
        arch::SerialWriteHex(VirtioVsockGuestCid());
        arch::SerialWrite(")\n");
    }
    else
    {
        arch::SerialWrite("[virtio-vsock-selftest] PASS (contract; no live device attached)\n");
    }
}

} // namespace duetos::drivers::virtio
