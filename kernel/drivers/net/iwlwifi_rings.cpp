#include "drivers/net/iwlwifi_rings.h"

#include "core/panic.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/zone.h"
#include "net/wireless/wifi_diag.h"

namespace duetos::drivers::net
{

namespace
{

namespace diag = duetos::net::wireless::diag;
namespace mm = duetos::mm;

struct DmaSlot
{
    mm::DmaBuffer buf;
    bool live;
};

constinit DmaSlot g_tx_dma[kIwlNumTxQueues] = {};
constinit DmaSlot g_rx_dma = {};
constinit DmaSlot g_rx_data_dma = {};
constinit DmaSlot g_rx_stts_dma = {};

inline constexpr u32 kTxScratchBytes = 4096;
constinit DmaSlot g_tx_scratch_dma[kIwlNumTxQueues] = {};

// Minimum 802.11 MAC header length (short Control frame: ACK/CTS = 10 B).
inline constexpr u32 kMin80211MacHdrBytes = 10;

u16 ReadLe16(const u8* p, u32 off)
{
    return static_cast<u16>(static_cast<u16>(p[off]) | (static_cast<u16>(p[off + 1u]) << 8u));
}

u32 ReadLe32(const u8* p, u32 off)
{
    return static_cast<u32>(p[off]) | (static_cast<u32>(p[off + 1u]) << 8u) | (static_cast<u32>(p[off + 2u]) << 16u) |
           (static_cast<u32>(p[off + 3u]) << 24u);
}

void ZeroTfd(IwlTfd* tfd)
{
    if (tfd == nullptr)
        return;
    tfd->reserved[0] = 0;
    tfd->reserved[1] = 0;
    tfd->reserved[2] = 0;
    tfd->num_tbs = 0;
    for (u32 i = 0; i < kIwlTfdMaxTbs; ++i)
    {
        tfd->tbs[i].addr_lo = 0;
        tfd->tbs[i].hi_n_len = 0;
    }
    tfd->pad = 0;
}

void Mmio32Write(const NicInfo& n, u32 off, u32 v)
{
    if (n.mmio_virt == nullptr || static_cast<u64>(off) + sizeof(u32) > n.mmio_size)
        return;
    *reinterpret_cast<volatile u32*>(static_cast<u8*>(n.mmio_virt) + off) = v;
    diag::Record(diag::Layer::Rings, "csr-w", off, v, 0, 0, "iwl");
}

u32 Mmio32Read(const NicInfo& n, u32 off)
{
    if (n.mmio_virt == nullptr || static_cast<u64>(off) + sizeof(u32) > n.mmio_size)
        return 0xFFFFFFFFu;
    const u32 v = *reinterpret_cast<volatile u32*>(static_cast<u8*>(n.mmio_virt) + off);
    diag::Record(diag::Layer::Rings, "csr-r", off, v, 0, 0, "iwl");
    return v;
}

void FreeAllRings()
{
    for (u32 q = 0; q < kIwlNumTxQueues; ++q)
    {
        if (g_tx_dma[q].live)
        {
            mm::FreeDmaCoherent(g_tx_dma[q].buf);
            g_tx_dma[q] = {};
        }
        if (g_tx_scratch_dma[q].live)
        {
            mm::FreeDmaCoherent(g_tx_scratch_dma[q].buf);
            g_tx_scratch_dma[q] = {};
        }
    }
    if (g_rx_dma.live)
    {
        mm::FreeDmaCoherent(g_rx_dma.buf);
        g_rx_dma = {};
    }
    if (g_rx_data_dma.live)
    {
        mm::FreeDmaCoherent(g_rx_data_dma.buf);
        g_rx_data_dma = {};
    }
    if (g_rx_stts_dma.live)
    {
        mm::FreeDmaCoherent(g_rx_stts_dma.buf);
        g_rx_stts_dma = {};
    }
}

::duetos::core::Result<void> PopulateRbdRing(IwlRxRing& rx, mm::PhysAddr data_pool_base)
{
    for (u32 i = 0; i < rx.size; ++i)
    {
        const u64 slot_phys = data_pool_base + static_cast<u64>(i) * static_cast<u64>(rx.data_buf_bytes);
        auto wr = IwlRbdWriteEntry(rx, i, slot_phys);
        if (!wr.has_value())
            return wr;
    }
    mm::DmaBuffer tmp{rx.dma_addr, rx.virt_base, static_cast<u64>(rx.size) * static_cast<u64>(rx.entry_bytes),
                      mm::Zone::Dma32};
    mm::DmaSyncForDevice(tmp, 0, tmp.bytes);
    return ::duetos::core::Result<void>{};
}

} // namespace

::duetos::core::Result<u32> IwlTfdBuildScatterGather(IwlTfd* out_tfd, const IwlTfdSegment* segments, u32 segment_count)
{
    if (out_tfd == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    ZeroTfd(out_tfd);
    if (segments == nullptr || segment_count == 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (segment_count > kIwlTfdMaxTbs)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    u32 total_bytes = 0;
    for (u32 i = 0; i < segment_count; ++i)
    {
        const IwlTfdSegment& seg = segments[i];
        if (seg.length == 0 || seg.dma_addr == 0)
        {
            ZeroTfd(out_tfd);
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        }
        if (seg.length > kIwlTfdMaxTbLen || seg.dma_addr > kIwlTfdMaxDmaAddr)
        {
            ZeroTfd(out_tfd);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
        }
        const u64 seg_end = seg.dma_addr + static_cast<u64>(seg.length) - 1ULL;
        if (seg_end > kIwlTfdMaxDmaAddr)
        {
            ZeroTfd(out_tfd);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
        }
        if (total_bytes > 0xFFFFFFFFu - seg.length)
        {
            ZeroTfd(out_tfd);
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
        }
        total_bytes += seg.length;

        out_tfd->tbs[i].addr_lo = static_cast<u32>(seg.dma_addr & 0xFFFFFFFFu);
        const u16 addr_hi4 = static_cast<u16>((seg.dma_addr >> 32u) & 0xFu);
        const u16 len12 = static_cast<u16>(seg.length & kIwlTfdMaxTbLen);
        out_tfd->tbs[i].hi_n_len = static_cast<u16>(addr_hi4 | static_cast<u16>(len12 << 4u));
    }

    out_tfd->num_tbs = static_cast<u8>(segment_count & 0x1Fu);
    out_tfd->pad = 0;
    return total_bytes;
}

::duetos::core::Result<u32> IwlTfdBuildHeaderPayload(IwlTfd* out_tfd, u64 mac_hdr_dma, u32 mac_hdr_len, u64 msdu_dma,
                                                     u32 msdu_len)
{
    if (out_tfd == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    ZeroTfd(out_tfd);
    if (mac_hdr_dma == 0 || mac_hdr_len < kMin80211MacHdrBytes || mac_hdr_len > kIwlTfdMaxTbLen)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (msdu_len > 0 && msdu_dma == 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    IwlTfdSegment segs[kIwlTfdMaxTbs] = {};
    u32 count = 0;
    segs[count++] = IwlTfdSegment{mac_hdr_dma, mac_hdr_len};

    u32 remaining = msdu_len;
    u64 cursor = msdu_dma;
    while (remaining > 0)
    {
        if (count >= kIwlTfdMaxTbs)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
        const u32 chunk = (remaining > kIwlTfdMaxTbLen) ? kIwlTfdMaxTbLen : remaining;
        if (cursor > kIwlTfdMaxDmaAddr || cursor + static_cast<u64>(chunk) - 1ULL > kIwlTfdMaxDmaAddr)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
        segs[count++] = IwlTfdSegment{cursor, chunk};
        cursor += static_cast<u64>(chunk);
        remaining -= chunk;
    }

    return IwlTfdBuildScatterGather(out_tfd, segs, count);
}

::duetos::core::Result<IwlTfdSegment> IwlTfdDecodeTb(const IwlTfd& tfd, u32 tb_index)
{
    const u32 count = static_cast<u32>(tfd.num_tbs & 0x1Fu);
    if (count > kIwlTfdMaxTbs || tb_index >= count)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 addr_lo = tfd.tbs[tb_index].addr_lo;
    const u16 hi_n_len = tfd.tbs[tb_index].hi_n_len;
    const u64 addr_hi4 = static_cast<u64>(hi_n_len & 0xFu);
    const u32 len = static_cast<u32>((hi_n_len >> 4u) & kIwlTfdMaxTbLen);
    const u64 addr = (addr_hi4 << 32u) | static_cast<u64>(addr_lo);
    return IwlTfdSegment{addr, len};
}

::duetos::core::Result<void> IwlRbdWriteEntry(IwlRxRing& rx, u32 slot, u64 phys_addr)
{
    if (rx.virt_base == nullptr || rx.size == 0 || slot >= rx.size || phys_addr == 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    if (rx.rbd_format == IwlRbdFormat::Legacy32Shift8)
    {
        if (rx.entry_bytes != kIwlRbdLegacy32Bytes)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        if ((phys_addr & kIwlRbdLegacyAlignMask) != 0ULL)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (phys_addr > kIwlRbdLegacyMaxPhys)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
        auto* rbd32 = static_cast<volatile u32*>(rx.virt_base);
        rbd32[slot] = static_cast<u32>(phys_addr >> kIwlRbdLegacyShift);
        return ::duetos::core::Result<void>{};
    }

    if (rx.rbd_format == IwlRbdFormat::Modern64)
    {
        if (rx.entry_bytes != kIwlRbdModern64Bytes)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        auto* rbd64 = static_cast<volatile u64*>(rx.virt_base);
        rbd64[slot] = phys_addr;
        return ::duetos::core::Result<void>{};
    }

    return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
}

::duetos::core::Result<u64> IwlRbdReadEntry(const IwlRxRing& rx, u32 slot)
{
    if (rx.virt_base == nullptr || rx.size == 0 || slot >= rx.size)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    if (rx.rbd_format == IwlRbdFormat::Legacy32Shift8)
    {
        if (rx.entry_bytes != kIwlRbdLegacy32Bytes)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        const auto* rbd32 = static_cast<const volatile u32*>(rx.virt_base);
        return static_cast<u64>(rbd32[slot]) << kIwlRbdLegacyShift;
    }

    if (rx.rbd_format == IwlRbdFormat::Modern64)
    {
        if (rx.entry_bytes != kIwlRbdModern64Bytes)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        const auto* rbd64 = static_cast<const volatile u64*>(rx.virt_base);
        return static_cast<u64>(rbd64[slot]);
    }

    return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
}

::duetos::core::Result<void> IwlRingsInit(NicInfo& n, IwlRingState* state)
{
    return IwlRingsInitWithFormat(n, state, IwlRbdFormat::Modern64);
}

::duetos::core::Result<void> IwlRingsInitWithFormat(NicInfo& n, IwlRingState* state, IwlRbdFormat rbd_format)
{
    KLOG_TRACE_SCOPE("drivers/net/iwlwifi_rings", "IwlRingsInitWithFormat");
    if (state == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "Init: null state pointer");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (rbd_format != IwlRbdFormat::Legacy32Shift8 && rbd_format != IwlRbdFormat::Modern64)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "Init: invalid RBD format");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    FreeAllRings();
    *state = {};
    KLOG_INFO_A2V(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "rings init", "tx_queues",
                  static_cast<::duetos::u64>(kIwlNumTxQueues), "tx_ring_size",
                  static_cast<::duetos::u64>(kIwlTxRingSize));
    diag::RecordOk(diag::Layer::Rings, "init-start", kIwlNumTxQueues, kIwlTxRingSize, static_cast<u64>(rbd_format));

    const mm::Zone kRingZone = mm::Zone::Dma32;

    // TX rings: each queue gets a 256-entry x 128 B = 32 KiB ring plus a 4 KiB scratch buffer.
    const u64 kTxBytes = static_cast<u64>(kIwlTxRingSize) * kIwlTfdBytes;
    for (u32 q = 0; q < kIwlNumTxQueues; ++q)
    {
        auto r = mm::AllocDmaCoherent(kTxBytes, kRingZone);
        if (!r.has_value())
        {
            diag::RecordErr(diag::Layer::Rings, "tx-dma-fail", static_cast<u32>(r.error()), q,
                            static_cast<u32>(kTxBytes), 0);
            FreeAllRings();
            return ::duetos::core::Err{r.error()};
        }
        g_tx_dma[q] = {r.value(), true};
        state->tx_queues[q].queue_id = q;
        state->tx_queues[q].size = kIwlTxRingSize;
        state->tx_queues[q].entry_bytes = kIwlTfdBytes;
        state->tx_queues[q].head = 0;
        state->tx_queues[q].tail = 0;
        state->tx_queues[q].dma_addr = r.value().phys;
        state->tx_queues[q].virt_base = r.value().virt;
        diag::RecordOk(diag::Layer::Rings, "tx-dma-allocated", q, static_cast<u32>(kTxBytes),
                       static_cast<u32>(r.value().phys));

        auto s = mm::AllocDmaCoherent(kTxScratchBytes, kRingZone);
        if (!s.has_value())
        {
            diag::RecordErr(diag::Layer::Rings, "tx-scratch-fail", static_cast<u32>(s.error()), q,
                            static_cast<u32>(kTxScratchBytes), 0);
            FreeAllRings();
            return ::duetos::core::Err{s.error()};
        }
        g_tx_scratch_dma[q] = {s.value(), true};
        diag::RecordOk(diag::Layer::Rings, "tx-scratch-allocated", q, static_cast<u32>(kTxScratchBytes),
                       static_cast<u32>(s.value().phys));
    }

    // RX descriptor ring: 256 x 4 B (Legacy32Shift8) or 256 x 8 B (Modern64).
    const u32 rbd_entry_bytes =
        (rbd_format == IwlRbdFormat::Legacy32Shift8) ? kIwlRbdLegacy32Bytes : kIwlRbdModern64Bytes;
    {
        const u64 kRxBytes = static_cast<u64>(kIwlRxRingSize) * static_cast<u64>(rbd_entry_bytes);
        auto r = mm::AllocDmaCoherent(kRxBytes, kRingZone);
        if (!r.has_value())
        {
            diag::RecordErr(diag::Layer::Rings, "rx-dma-fail", static_cast<u32>(r.error()), static_cast<u32>(kRxBytes),
                            0, 0);
            FreeAllRings();
            return ::duetos::core::Err{r.error()};
        }
        g_rx_dma = {r.value(), true};
        state->rx_ring.size = kIwlRxRingSize;
        state->rx_ring.entry_bytes = rbd_entry_bytes;
        state->rx_ring.dma_addr = r.value().phys;
        state->rx_ring.virt_base = r.value().virt;
        state->rx_ring.rbd_format = rbd_format;
        diag::RecordOk(diag::Layer::Rings, "rx-dma-allocated", static_cast<u32>(kRxBytes),
                       static_cast<u32>(r.value().phys), static_cast<u64>(rbd_format));
    }

    // RX status block (`rb_stts`) DMA-coherent page.
    {
        auto stts = mm::AllocDmaCoherent(sizeof(IwlRbStatus), kRingZone);
        if (!stts.has_value())
        {
            diag::RecordErr(diag::Layer::Rings, "rx-stts-fail", static_cast<u32>(stts.error()),
                            static_cast<u32>(sizeof(IwlRbStatus)), 0, 0);
            FreeAllRings();
            return ::duetos::core::Err{stts.error()};
        }
        g_rx_stts_dma = {stts.value(), true};
        state->rx_ring.rb_stts_dma_addr = stts.value().phys;
        state->rx_ring.rb_stts_virt = stts.value().virt;
    }

    // RX data-buffer pool: contiguous 1 MiB Dma32 run carved into 256 x 4 KiB slots.
    {
        const u64 kPoolBytes = static_cast<u64>(kIwlRxRingSize) * static_cast<u64>(kIwlRxDataBufBytes);
        auto r = mm::AllocDmaCoherent(kPoolBytes, kRingZone);
        if (!r.has_value())
        {
            diag::RecordErr(diag::Layer::Rings, "rx-data-pool-fail", static_cast<u32>(r.error()),
                            static_cast<u32>(kPoolBytes), 0, 0);
            FreeAllRings();
            return ::duetos::core::Err{r.error()};
        }
        g_rx_data_dma = {r.value(), true};
        state->rx_ring.data_pool_phys = r.value().phys;
        state->rx_ring.data_pool_virt = r.value().virt;
        state->rx_ring.data_buf_bytes = kIwlRxDataBufBytes;
        diag::RecordOk(diag::Layer::Rings, "rx-data-pool-allocated", static_cast<u32>(kPoolBytes),
                       static_cast<u32>(r.value().phys), 0);

        auto pop = PopulateRbdRing(state->rx_ring, r.value().phys);
        if (!pop.has_value())
        {
            FreeAllRings();
            *state = {};
            return pop;
        }
    }

    // Program FH base registers with ring 0 physical addresses (guarded by mmio_virt != nullptr).
    const u64 tfd0 = state->tx_queues[0].dma_addr;
    Mmio32Write(n, kFhTfdbBaseLow, static_cast<u32>(tfd0 & 0xFFFFFFFFu));
    Mmio32Write(n, kFhTfdbBaseHigh, static_cast<u32>(tfd0 >> 32u));
    Mmio32Write(n, kFhRscsrChnl0Rbdcb, static_cast<u32>(state->rx_ring.dma_addr & 0xFFFFFFFFu));
    Mmio32Write(n, kFhRscsrChnl0Stts, static_cast<u32>((state->rx_ring.rb_stts_dma_addr >> 4u) & 0xFFFFFFFFu));
    Mmio32Write(n, kFhRscsrChnl0Sbrb, 0);
    Mmio32Write(n, kFhRscsrChnl0Wptr, kIwlRxRingSize - 1u);
    state->rx_ring.read_index = 0;
    state->rx_ring.write_index = kIwlRxRingSize - 1u;

    state->initialized = true;
    diag::RecordOk(diag::Layer::Rings, "init-done", static_cast<u64>(rbd_format), 0, 0);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> IwlRingsTeardown(NicInfo& n, IwlRingState* state)
{
    if (state == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "Teardown: null state pointer");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "rings teardown");
    diag::RecordOk(diag::Layer::Rings, "teardown", 0, 0, 0);
    Mmio32Write(n, kFhRscsrChnl0Wptr, 0);
    Mmio32Write(n, kFhTcsrChnlTxConfig, 0);
    FreeAllRings();
    for (u32 q = 0; q < kIwlNumTxQueues; ++q)
    {
        state->tx_queues[q].dma_addr = 0;
        state->tx_queues[q].virt_base = nullptr;
    }
    state->rx_ring.dma_addr = 0;
    state->rx_ring.virt_base = nullptr;
    state->rx_ring.data_pool_phys = 0;
    state->rx_ring.data_pool_virt = nullptr;
    state->rx_ring.rb_stts_dma_addr = 0;
    state->rx_ring.rb_stts_virt = nullptr;
    state->initialized = false;
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> IwlRingsSubmitTxScatterGather(NicInfo& n, IwlRingState* state, u32 queue_id,
                                                           const IwlTfdSegment* segments, u32 segment_count)
{
    if (state == nullptr || queue_id >= kIwlNumTxQueues || segments == nullptr || segment_count == 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTxSG: bad args; queue_id",
                     static_cast<u64>(queue_id));
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (!state->initialized)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTxSG: rings not init");
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }

    IwlTxRing& q = state->tx_queues[queue_id];
    if (q.virt_base == nullptr || q.size == 0 || (q.size & (q.size - 1u)) != 0 || q.head >= q.size || q.tail >= q.size)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTxSG: bad ring state",
                     static_cast<u64>(queue_id));
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }

    const u32 next_head = (q.head + 1u) % q.size;
    if (next_head == q.tail)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTxSG: TX ring full",
                     static_cast<u64>(queue_id));
        diag::RecordErr(diag::Layer::Tx, "tx-ring-full", static_cast<u32>(::duetos::core::ErrorCode::Busy), queue_id,
                        q.head, q.tail);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
    }

    IwlTfd staged{};
    auto build_res = IwlTfdBuildScatterGather(&staged, segments, segment_count);
    if (!build_res.has_value())
        return ::duetos::core::Err{build_res.error()};

    auto* ring = static_cast<IwlTfd*>(q.virt_base);
    ring[q.head] = staged;
    mm::DmaBuffer ring_view{q.dma_addr, q.virt_base, static_cast<u64>(q.size) * kIwlTfdBytes, mm::Zone::Dma32};
    mm::DmaSyncForDevice(ring_view, static_cast<u64>(q.head) * kIwlTfdBytes, kIwlTfdBytes);

    q.head = next_head;
    Mmio32Write(n, kHbusTargWrptr, (queue_id << 8u) | q.head);
    ++q.doorbell_count;
    diag::RecordOk(diag::Layer::Tx, "tx-doorbell-sg", queue_id, q.head, build_res.value());
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> IwlRingsSubmitTx(NicInfo& n, IwlRingState* state, u32 queue_id, const u8* frame,
                                              u32 frame_len)
{
    if (state == nullptr || queue_id >= kIwlNumTxQueues || frame == nullptr)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTx: bad args; queue_id",
                     static_cast<u64>(queue_id));
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (!state->initialized)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTx: rings not initialized");
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }
    if (frame_len == 0 || frame_len > kIwlTfdMaxTbLen)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTx: bad frame_len",
                     static_cast<u64>(frame_len));
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (!g_tx_scratch_dma[queue_id].live)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTx: scratch missing for q",
                     static_cast<u64>(queue_id));
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }

    IwlTxRing& q = state->tx_queues[queue_id];
    if (q.virt_base == nullptr || q.size == 0 || (q.size & (q.size - 1u)) != 0 || q.head >= q.size || q.tail >= q.size)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTx: bad ring state for q",
                     static_cast<u64>(queue_id));
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }
    const u32 next_head = (q.head + 1u) % q.size;
    if (next_head == q.tail)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTx: TX ring full for q",
                     static_cast<u64>(queue_id));
        diag::RecordErr(diag::Layer::Tx, "tx-ring-full", static_cast<u32>(::duetos::core::ErrorCode::Busy), queue_id,
                        q.head, q.tail);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
    }
    diag::RecordOk(diag::Layer::Tx, "tx-submit-intent", queue_id, frame_len, q.head);

    auto* dst = static_cast<u8*>(g_tx_scratch_dma[queue_id].buf.virt);
    for (u32 i = 0; i < frame_len; ++i)
        dst[i] = frame[i];
    mm::DmaSyncForDevice(g_tx_scratch_dma[queue_id].buf, 0, frame_len);

    const IwlTfdSegment seg{g_tx_scratch_dma[queue_id].buf.phys, frame_len};
    return IwlRingsSubmitTxScatterGather(n, state, queue_id, &seg, 1u);
}

u32 IwlRingsApplyTxCompletions(IwlRingState* state, u32 queue_id, u32 chip_rdptr)
{
    if (state == nullptr || queue_id >= kIwlNumTxQueues || !state->initialized)
        return 0;
    IwlTxRing& q = state->tx_queues[queue_id];
    if (q.size == 0 || (q.size & (q.size - 1u)) != 0 || q.head >= q.size || q.tail >= q.size)
        return 0;
    if (chip_rdptr == 0xFFFFFFFFu)
        return 0;
    const u32 mask = q.size - 1u;
    const u32 chip = chip_rdptr & mask;
    if (q.head == q.tail)
    {
        diag::RecordOk(diag::Layer::Tx, "tx-poll-quiet", queue_id, q.head, q.tail);
        return 0;
    }
    if (chip == q.tail)
    {
        ++q.stuck_polls;
        diag::RecordOk(diag::Layer::Tx, "tx-poll-stuck", queue_id, q.head, q.stuck_polls);
        return 0;
    }
    const u32 outstanding = (q.head - q.tail) & mask;
    const u32 advance = (chip - q.tail) & mask;
    if (advance > outstanding)
    {
        ++q.stuck_polls;
        diag::RecordErr(diag::Layer::Tx, "tx-poll-bad-rdptr", static_cast<u32>(::duetos::core::ErrorCode::Corrupt),
                        queue_id, chip, q.head);
        return 0;
    }
    u32 reclaimed = 0;
    while (q.tail != chip)
    {
        q.tail = (q.tail + 1u) & mask;
        ++q.completion_count;
        ++reclaimed;
    }
    q.stuck_polls = 0;
    diag::RecordOk(diag::Layer::Tx, "tx-poll-reclaim", queue_id, reclaimed, q.tail);
    return reclaimed;
}

u32 IwlRingsPollTxCompletions(NicInfo& n, IwlRingState* state, u32 queue_id)
{
    if (state == nullptr || queue_id >= kIwlNumTxQueues || !state->initialized)
        return 0;
    const u32 off = kScdQueueRdptr0 + queue_id * kScdQueueRdptrStride;
    const u32 chip_rdptr = Mmio32Read(n, off);
    return IwlRingsApplyTxCompletions(state, queue_id, chip_rdptr);
}

u32 IwlRingsConsumeRxBatch(NicInfo& n, IwlRingState* state, u32 max_frames, IwlRxDeliverFn deliver, void* ctx)
{
    if (state == nullptr || !state->initialized)
        return 0;

    IwlRxRing& rx = state->rx_ring;
    if (rx.virt_base == nullptr || rx.data_pool_virt == nullptr || rx.rb_stts_virt == nullptr || rx.size == 0 ||
        (rx.size & (rx.size - 1u)) != 0 || rx.data_buf_bytes <= sizeof(IwlRxPacketHeader))
        return 0;

    const u32 mask = rx.size - 1u;
    rx.read_index &= mask;

    // Synchronize hardware-written rb_stts before reading closed_rb_num.
    const mm::DmaBuffer stts_view{rx.rb_stts_dma_addr, rx.rb_stts_virt, sizeof(IwlRbStatus), mm::Zone::Dma32};
    mm::DmaSyncForCpu(stts_view, 0, sizeof(IwlRbStatus));

    const auto* stts_bytes = static_cast<const u8*>(rx.rb_stts_virt);
    const u16 closed_raw = static_cast<u16>(ReadLe16(stts_bytes, 0) & kIwlRbSttsClosedMask);
    const u32 closed_idx = static_cast<u32>(closed_raw) & mask;
    const u32 pending = (closed_idx - rx.read_index) & mask;
    if (pending == 0)
    {
        diag::RecordOk(diag::Layer::Rx, "rx-service-empty", rx.read_index, closed_raw, 0);
        ++rx.ring_advance_count;
        return 0;
    }

    const u32 limit = (max_frames == 0 || max_frames > pending) ? pending : max_frames;
    const mm::DmaBuffer pool_view{rx.data_pool_phys, rx.data_pool_virt,
                                  static_cast<u64>(rx.size) * static_cast<u64>(rx.data_buf_bytes), mm::Zone::Dma32};
    const mm::DmaBuffer rbd_view{rx.dma_addr, rx.virt_base,
                                 static_cast<u64>(rx.size) * static_cast<u64>(rx.entry_bytes), mm::Zone::Dma32};

    u32 delivered = 0;
    for (u32 i = 0; i < limit; ++i)
    {
        const u32 slot = rx.read_index;
        const u64 slot_off = static_cast<u64>(slot) * static_cast<u64>(rx.data_buf_bytes);
        mm::DmaSyncForCpu(pool_view, slot_off, rx.data_buf_bytes);

        const u8* pkt = static_cast<const u8*>(rx.data_pool_virt) + slot_off;
        const u32 len_n_flags = ReadLe32(pkt, 0);
        const u32 payload_len = len_n_flags & kIwlRxLenMask;
        const u32 max_payload = rx.data_buf_bytes - static_cast<u32>(sizeof(IwlRxPacketHeader));

        if (payload_len == 0 || payload_len > max_payload)
        {
            ++rx.malformed_packets;
            diag::RecordErr(diag::Layer::Rx, "rx-malformed", static_cast<u32>(::duetos::core::ErrorCode::Corrupt), slot,
                            payload_len, max_payload);
        }
        else
        {
            IwlRxFrameMeta meta{};
            meta.slot_index = slot;
            meta.frame_len = payload_len;
            meta.flags = len_n_flags & ~kIwlRxLenMask;
            meta.cmd_id = pkt[4];
            meta.group_id = pkt[5];
            meta.sequence = ReadLe16(pkt, 6);
            meta.rssi_dbm = static_cast<i8>(pkt[8]);
            meta.channel = pkt[9];
            meta.rate_n_flags = ReadLe16(pkt, 10);

            if (deliver != nullptr)
                deliver(meta, pkt + sizeof(IwlRxPacketHeader), payload_len, ctx);

            ++rx.frames_received;
            ++delivered;
        }

        // Recycle/replenish this RBD slot back to hardware in the configured format.
        const u64 slot_phys = rx.data_pool_phys + slot_off;
        auto wr = IwlRbdWriteEntry(rx, slot, slot_phys);
        if (wr.has_value())
        {
            mm::DmaSyncForDevice(rbd_view, static_cast<u64>(slot) * static_cast<u64>(rx.entry_bytes), rx.entry_bytes);
            ++rx.replenish_count;
            rx.write_index = slot;
        }

        rx.read_index = (slot + 1u) & mask;
    }

    Mmio32Write(n, kFhRscsrChnl0Wptr, rx.write_index);
    ++rx.ring_advance_count;
    diag::RecordOk(diag::Layer::Rx, "rx-drain-batch", delivered, rx.read_index, rx.write_index);
    return delivered;
}

u32 IwlRingsServiceRx(NicInfo& n, IwlRingState* state)
{
    if (state == nullptr || !state->initialized)
        return 0;
    return IwlRingsConsumeRxBatch(n, state, 32u, nullptr, nullptr);
}

namespace
{
IwlRingState g_singleton_state{};
NicInfo* g_singleton_owner = nullptr;
} // namespace

::duetos::core::Result<void> IwlRingsActivate(NicInfo& n)
{
    if (g_singleton_owner == &n)
        return {};
    if (g_singleton_owner != nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings",
                    "Activate: another NIC already owns the singleton ring state");
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }
    auto r = IwlRingsInit(n, &g_singleton_state);
    if (!r.has_value())
        return r;
    g_singleton_owner = &n;
    return {};
}

void IwlRingsDeactivate()
{
    if (g_singleton_owner == nullptr)
        return;
    (void)IwlRingsTeardown(*g_singleton_owner, &g_singleton_state);
    g_singleton_state = {};
    g_singleton_owner = nullptr;
}

u32 IwlRingsServicePending(NicInfo& n)
{
    if (g_singleton_owner != &n)
        return 0;
    u32 total = 0;
    for (u32 q = 0; q < kIwlNumTxQueues; ++q)
        total += IwlRingsPollTxCompletions(n, &g_singleton_state, q);
    (void)IwlRingsServiceRx(n, &g_singleton_state);
    return total;
}

void IwlRingsSelfTest()
{
    KLOG_TRACE_SCOPE("drivers/net/iwlwifi_rings", "IwlRingsSelfTest");
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings",
                "self-test: init + DMA-coherent ring alloc + multi-TB TFD + RBD formats + teardown");
    NicInfo n{};
    n.mmio_virt = nullptr;
    IwlRingState s{};
    auto ir = IwlRingsInit(n, &s);
    KASSERT(ir.has_value(), "drivers/net/iwlwifi_rings", "rings-init failed");
    KASSERT(s.initialized, "drivers/net/iwlwifi_rings", "rings.initialized=false after init");
    KASSERT(s.tx_queues[0].size == kIwlTxRingSize, "drivers/net/iwlwifi_rings", "tx ring size wrong");
    KASSERT(s.rx_ring.size == kIwlRxRingSize, "drivers/net/iwlwifi_rings", "rx ring size wrong");
    KASSERT(s.rx_ring.rbd_format == IwlRbdFormat::Modern64, "drivers/net/iwlwifi_rings", "default rbd format wrong");
    KASSERT(s.tx_queues[0].dma_addr != 0, "drivers/net/iwlwifi_rings", "tx[0] dma_addr=0 after init");
    KASSERT(s.tx_queues[0].virt_base != nullptr, "drivers/net/iwlwifi_rings", "tx[0] virt_base=null after init");
    KASSERT(s.rx_ring.dma_addr != 0, "drivers/net/iwlwifi_rings", "rx dma_addr=0 after init");
    KASSERT(s.rx_ring.virt_base != nullptr, "drivers/net/iwlwifi_rings", "rx virt_base=null after init");
    KASSERT(s.tx_queues[0].dma_addr < (4ULL * 1024 * 1024 * 1024), "drivers/net/iwlwifi_rings",
            "tx[0] phys above Dma32 ceiling");
    KASSERT(s.rx_ring.dma_addr < (4ULL * 1024 * 1024 * 1024), "drivers/net/iwlwifi_rings",
            "rx phys above Dma32 ceiling");

    {
        const u8 dummy[16] = {0xDE, 0xAD, 0xBE, 0xEF};
        const u32 head_before = s.tx_queues[0].head;
        auto sr = IwlRingsSubmitTx(n, &s, 0, dummy, sizeof(dummy));
        KASSERT(sr.has_value(), "drivers/net/iwlwifi_rings", "submit must succeed once TFD-build is wired");
        KASSERT(s.tx_queues[0].head == (head_before + 1u) % kIwlTxRingSize, "drivers/net/iwlwifi_rings",
                "head did not advance after submit");
        KASSERT(s.tx_queues[0].doorbell_count == 1u, "drivers/net/iwlwifi_rings", "doorbell counter did not bump");

        auto* ring = static_cast<IwlTfd*>(s.tx_queues[0].virt_base);
        KASSERT(ring[head_before].num_tbs == 1u, "drivers/net/iwlwifi_rings", "num_tbs not 1 after submit");
        const u16 packed = ring[head_before].tbs[0].hi_n_len;
        const u16 packed_len = static_cast<u16>((packed >> 4u) & 0xFFFu);
        KASSERT(packed_len == sizeof(dummy), "drivers/net/iwlwifi_rings", "packed len in TFD wrong");

        KASSERT(s.tx_queues[0].head == 1u, "drivers/net/iwlwifi_rings", "expected head=1 before completion poll");
        KASSERT(s.tx_queues[0].tail == 0u, "drivers/net/iwlwifi_rings", "expected tail=0 before completion poll");
        KASSERT(IwlRingsPollTxCompletions(n, &s, 0) == 0u, "drivers/net/iwlwifi_rings",
                "poll without MMIO must report zero reclaims");
        KASSERT(s.tx_queues[0].tail == 0u, "drivers/net/iwlwifi_rings",
                "tail must not advance when chip returns no progress");
        KASSERT(IwlRingsApplyTxCompletions(&s, 0, 0) == 0u, "drivers/net/iwlwifi_rings",
                "apply with rdptr==tail must reclaim nothing");
        KASSERT(s.tx_queues[0].stuck_polls == 1u, "drivers/net/iwlwifi_rings", "stuck_polls did not bump");
        KASSERT(IwlRingsApplyTxCompletions(&s, 0, 1) == 1u, "drivers/net/iwlwifi_rings",
                "apply with rdptr==1 must reclaim 1 slot");
        KASSERT(s.tx_queues[0].tail == 1u, "drivers/net/iwlwifi_rings", "tail did not advance to 1");
        KASSERT(s.tx_queues[0].completion_count == 1u, "drivers/net/iwlwifi_rings", "completion_count did not bump");
        KASSERT(s.tx_queues[0].stuck_polls == 0u, "drivers/net/iwlwifi_rings", "stuck_polls did not clear");
        const u32 stuck_before = s.tx_queues[0].stuck_polls;
        KASSERT(IwlRingsApplyTxCompletions(&s, 0, 1) == 0u, "drivers/net/iwlwifi_rings",
                "quiet-ring apply must reclaim nothing");
        KASSERT(s.tx_queues[0].stuck_polls == stuck_before, "drivers/net/iwlwifi_rings",
                "quiet ring must not bump stuck_polls");
    }

    // Multi-TB scatter-gather TFD + header/payload split sanity check.
    {
        IwlTfd tfd{};
        auto hp = IwlTfdBuildHeaderPayload(&tfd, 0x0000000100001000ULL, 24u, 0x0000000200002000ULL, 1500u);
        KASSERT(hp.has_value() && hp.value() == 1524u, "drivers/net/iwlwifi_rings", "header/payload TFD build failed");
        KASSERT(tfd.num_tbs == 2u, "drivers/net/iwlwifi_rings", "header/payload TFD num_tbs wrong");
        auto tb0 = IwlTfdDecodeTb(tfd, 0u);
        auto tb1 = IwlTfdDecodeTb(tfd, 1u);
        KASSERT(tb0.has_value() && tb0.value().dma_addr == 0x0000000100001000ULL && tb0.value().length == 24u,
                "drivers/net/iwlwifi_rings", "header TB decode mismatch");
        KASSERT(tb1.has_value() && tb1.value().dma_addr == 0x0000000200002000ULL && tb1.value().length == 1500u,
                "drivers/net/iwlwifi_rings", "payload TB decode mismatch");
    }

    KASSERT(!IwlRingsSubmitTx(n, &s, 0, reinterpret_cast<const u8*>(&s), 0).has_value(), "drivers/net/iwlwifi_rings",
            "zero-len submit must fail");
    KASSERT(!IwlRingsSubmitTx(n, &s, 0, reinterpret_cast<const u8*>(&s), 0x1000).has_value(),
            "drivers/net/iwlwifi_rings", "oversized submit must fail");

    KASSERT(IwlRingsServiceRx(n, &s) == 0u, "drivers/net/iwlwifi_rings", "rx service should be empty");

    {
        auto* rbd = static_cast<volatile u64*>(s.rx_ring.virt_base);
        const u64 base = rbd[0];
        KASSERT(base != 0, "drivers/net/iwlwifi_rings", "rbd[0] not populated");
        KASSERT(rbd[1] == base + kIwlRxDataBufBytes, "drivers/net/iwlwifi_rings", "rbd[1] not contiguous with rbd[0]");
        KASSERT(rbd[kIwlRxRingSize - 1u] == base + (kIwlRxRingSize - 1u) * static_cast<u64>(kIwlRxDataBufBytes),
                "drivers/net/iwlwifi_rings", "rbd[last] phys mismatch");
    }

    auto tr = IwlRingsTeardown(n, &s);
    KASSERT(tr.has_value(), "drivers/net/iwlwifi_rings", "teardown failed");
    KASSERT(!s.initialized, "drivers/net/iwlwifi_rings", "rings.initialized=true after teardown");
    KASSERT(s.tx_queues[0].dma_addr == 0, "drivers/net/iwlwifi_rings", "tx[0] dma_addr leaked after teardown");
    KASSERT(s.rx_ring.dma_addr == 0, "drivers/net/iwlwifi_rings", "rx dma_addr leaked after teardown");

    // Verify Legacy32Shift8 RBD format init + decode + teardown cleanly.
    {
        IwlRingState legacy{};
        auto lr = IwlRingsInitWithFormat(n, &legacy, IwlRbdFormat::Legacy32Shift8);
        KASSERT(lr.has_value(), "drivers/net/iwlwifi_rings", "legacy32 rings-init failed");
        KASSERT(legacy.rx_ring.entry_bytes == kIwlRbdLegacy32Bytes, "drivers/net/iwlwifi_rings",
                "legacy32 entry_bytes wrong");
        auto r0 = IwlRbdReadEntry(legacy.rx_ring, 0u);
        auto r1 = IwlRbdReadEntry(legacy.rx_ring, 1u);
        KASSERT(r0.has_value() && r1.has_value() && r1.value() == r0.value() + kIwlRxDataBufBytes,
                "drivers/net/iwlwifi_rings", "legacy32 rbd decode mismatch");
        auto ltr = IwlRingsTeardown(n, &legacy);
        KASSERT(ltr.has_value(), "drivers/net/iwlwifi_rings", "legacy32 teardown failed");
    }

    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings",
                "self-test OK (init + DMA + multi-TB TFD + Legacy32/Modern64 RBD + Dma32 ceiling + teardown verified)");
}

} // namespace duetos::drivers::net
