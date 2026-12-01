#include "drivers/net/iwlwifi_rings.h"

#include "core/panic.h"
#include "diag/fix_journal.h"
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

// Per-queue DMA buffers. One pool slot per (TX queue, RX ring) so
// the bookkeeping stays inside the TU — the public IwlRingState
// only carries the device-visible phys + the kernel-VA virt the
// driver code reads/writes through (already matches the existing
// IwlTxRing / IwlRxRing fields).
struct DmaSlot
{
    mm::DmaBuffer buf;
    bool live;
};
constinit DmaSlot g_tx_dma[kIwlNumTxQueues] = {};
constinit DmaSlot g_rx_dma = {};

// RX data-buffer pool. The RBD ring itself only carries 256 ×
// 8-byte phys-addr descriptors; each descriptor points at a 4 KiB
// buffer the chip writes received frames into. We allocate the
// pool as one contiguous 1 MiB run so the per-buffer phys addrs
// are deterministic (pool_base + 4 KiB × i) and the driver doesn't
// need to track a list of independent allocations.
inline constexpr u32 kRxDataBufBytes = 4096;
constinit DmaSlot g_rx_data_dma = {};

// Per-queue TX scratch buffer. The TFD format references frame
// bytes by phys+len; the simplest v0 path is a single 4 KiB
// scratch per queue that every SubmitTx copies into. Real
// drivers run a per-slot pool sized to in-flight depth, but
// without TX completion polling (its own slice) the v0 path
// serialises one frame per queue and that's fine. 802.11 frames
// max ~2300 B even with aggregation; 4 KiB is generous.
inline constexpr u32 kTxScratchBytes = 4096;
constinit DmaSlot g_tx_scratch_dma[kIwlNumTxQueues] = {};

// TFD on-wire layout. Modern iwlwifi (7000-series+) packs:
//   bytes 0..2 : reserved
//   byte 3     : num_tbs (bits 0..4)
//   bytes 4..123 : 20 × 6-byte transfer-buffer entries
//     entry layout: addr_lo (4 B) + hi_n_len (2 B), where
//       hi_n_len = (len[0..11] << 4) | addr[32..35]
//   bytes 124..127 : pad
// Captured from the public Linux iwl-fh.h ABI; older chips use a
// different packing — GAP for that branch, see below.
struct __attribute__((packed)) IwlTfdTb
{
    u32 addr_lo;
    u16 hi_n_len;
};
struct __attribute__((packed)) IwlTfd
{
    u8 reserved[3];
    u8 num_tbs;
    IwlTfdTb tbs[20];
    u32 pad;
};
static_assert(sizeof(IwlTfd) == kIwlTfdBytes, "TFD layout drift");

void TfdEntrySet(IwlTfd& e, mm::PhysAddr phys, u32 len)
{
    e.reserved[0] = 0;
    e.reserved[1] = 0;
    e.reserved[2] = 0;
    e.num_tbs = 1;
    e.tbs[0].addr_lo = static_cast<u32>(phys & 0xFFFFFFFFu);
    const u16 addr_hi4 = static_cast<u16>((phys >> 32) & 0xFu);
    const u16 len12 = static_cast<u16>(len & 0xFFFu);
    e.tbs[0].hi_n_len = static_cast<u16>(addr_hi4 | (len12 << 4));
    for (u32 i = 1; i < 20; ++i)
    {
        e.tbs[i].addr_lo = 0;
        e.tbs[i].hi_n_len = 0;
    }
    e.pad = 0;
}

void Mmio32Write(const NicInfo& n, u32 off, u32 v)
{
    if (n.mmio_virt == nullptr || static_cast<u64>(off) + sizeof(u32) > n.mmio_size)
        return;
    *reinterpret_cast<volatile u32*>(static_cast<u8*>(n.mmio_virt) + off) = v;
    diag::Record(diag::Layer::Rings, "csr-w", off, v, 0, 0, "iwl");
}

[[maybe_unused]] u32 Mmio32Read(const NicInfo& n, u32 off)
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
}

// Populate the RBD ring with one phys-addr per slot pointing into
// the contiguous data-buffer pool. Modern iwlwifi (7000-series and
// later) treats each RBD as a 64-bit physical address; legacy
// chips use a 32-bit-shifted-by-8 form. v0 writes 64-bit and
// captures the legacy variant as a GAP — every chip in the
// supported matrix is 7000-series+.
// GAP: legacy < 7000-series RBD format (32-bit, shifted 8).
void PopulateRbdRing(IwlRxRing& rx, mm::PhysAddr data_pool_base)
{
    FIX_NOTE_GAP("drivers/net/iwlwifi_rings.cpp:LegacyRbd32", "support legacy pre-7000 iwlwifi 32-bit RBD format");
    KLOG_ONCE_WARN("drivers/net", "fix-journal hot: support legacy pre-7000 iwlwifi 32-bit");
    auto* rbd = static_cast<volatile u64*>(rx.virt_base);
    for (u32 i = 0; i < rx.size; ++i)
        rbd[i] = data_pool_base + static_cast<u64>(i) * kRxDataBufBytes;
    mm::DmaBuffer tmp{0, rx.virt_base, static_cast<u64>(rx.size) * kIwlRbdBytes, mm::Zone::Dma32};
    mm::DmaSyncForDevice(tmp, 0, tmp.bytes);
}

} // namespace

::duetos::core::Result<void> IwlRingsInit(NicInfo& n, IwlRingState* state)
{
    KLOG_TRACE_SCOPE("drivers/net/iwlwifi_rings", "IwlRingsInit");
    if (state == nullptr)
    {
        KLOG_WARN_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "Init: null state pointer");
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    FreeAllRings();
    *state = {};
    KLOG_INFO_A2V(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "rings init", "tx_queues",
                  static_cast<::duetos::u64>(kIwlNumTxQueues), "tx_ring_size",
                  static_cast<::duetos::u64>(kIwlTxRingSize));
    diag::RecordOk(diag::Layer::Rings, "init-start", kIwlNumTxQueues, kIwlTxRingSize, kIwlRxRingSize);

    // Every iwlwifi chip in the supported matrix is 32-bit DMA-
    // capable for the descriptor rings (the data buffers can be
    // 64-bit on newer parts but the descriptors themselves still
    // expect <4 GiB physical addresses). Dma32 is the right zone.
    const mm::Zone kRingZone = mm::Zone::Dma32;

    // TX rings: each queue gets a 256-entry × 128 B = 32 KiB ring,
    // plus one 4 KiB scratch buffer for SubmitTx to copy frame
    // bytes into (TFD entries reference frames by phys, not by
    // value).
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

    // RX descriptor ring: 256-entry × 8 B = 2 KiB.
    {
        const u64 kRxBytes = static_cast<u64>(kIwlRxRingSize) * kIwlRbdBytes;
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
        state->rx_ring.entry_bytes = kIwlRbdBytes;
        state->rx_ring.dma_addr = r.value().phys;
        state->rx_ring.virt_base = r.value().virt;
        diag::RecordOk(diag::Layer::Rings, "rx-dma-allocated", static_cast<u32>(kRxBytes),
                       static_cast<u32>(r.value().phys), 0);
    }

    // RX data-buffer pool: one contiguous 1 MiB Dma32 run carved
    // into 256 × 4 KiB slots (slot i lives at pool_base + 4 KiB·i).
    // Each RBD entry is populated with the per-slot phys addr;
    // the chip writes received frames into the slot pointed to by
    // RBD[read_index] then advances. The driver hands buffers back
    // to the chip by re-publishing them and bumping the write
    // pointer. v0 hands all 256 to the chip up-front.
    {
        const u64 kPoolBytes = static_cast<u64>(kIwlRxRingSize) * kRxDataBufBytes;
        auto r = mm::AllocDmaCoherent(kPoolBytes, kRingZone);
        if (!r.has_value())
        {
            diag::RecordErr(diag::Layer::Rings, "rx-data-pool-fail", static_cast<u32>(r.error()),
                            static_cast<u32>(kPoolBytes), 0, 0);
            FreeAllRings();
            return ::duetos::core::Err{r.error()};
        }
        g_rx_data_dma = {r.value(), true};
        diag::RecordOk(diag::Layer::Rings, "rx-data-pool-allocated", static_cast<u32>(kPoolBytes),
                       static_cast<u32>(r.value().phys), 0);
        PopulateRbdRing(state->rx_ring, r.value().phys);
    }

    // Program FH base registers with the real ring 0 physical
    // addresses (queue 0 is the command queue). Other queues are
    // mapped via per-queue base regs that don't exist as constants
    // in this file yet — wiring them up is part of the per-vendor
    // bring-up slice that consumes this DMA.
    const u64 tfd0 = state->tx_queues[0].dma_addr;
    Mmio32Write(n, kFhTfdbBaseLow, static_cast<u32>(tfd0 & 0xFFFFFFFFu));
    Mmio32Write(n, kFhTfdbBaseHigh, static_cast<u32>(tfd0 >> 32));
    Mmio32Write(n, kFhRscsrChnl0Rbdcb, static_cast<u32>(state->rx_ring.dma_addr & 0xFFFFFFFFu));
    Mmio32Write(n, kFhRscsrChnl0Sbrb, 0);
    // Advance the RX write pointer to (size - 1) so the chip sees
    // every RBD slot as ready-to-fill. Read pointer starts at 0;
    // hardware advances it as it fills slots, then the driver bumps
    // the write pointer past the position it has finished
    // processing. v0 publishes all 256 up-front and the bottom-half
    // (when it lands) re-publishes one slot at a time.
    Mmio32Write(n, kFhRscsrChnl0Wptr, kIwlRxRingSize - 1);
    state->rx_ring.read_index = 0;

    state->initialized = true;
    diag::RecordOk(diag::Layer::Rings, "init-done", 0, 0, 0);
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
    state->initialized = false;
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
    // 12-bit length field in the TFD TB hi_n_len caps individual
    // transfer-buffer length at 4095 B; our v0 scratch is 4 KiB so
    // anything longer was already a structural problem.
    if (frame_len == 0 || frame_len > 0xFFFu)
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
    if (q.virt_base == nullptr || q.size == 0 || (q.size & (q.size - 1)) != 0 || q.head >= q.size || q.tail >= q.size)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTx: bad ring state for q",
                     static_cast<u64>(queue_id));
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }
    // Keep one sentinel slot free so head == tail unambiguously means empty
    // and live in-flight TFDs are never overwritten.
    const u32 next_head = (q.head + 1) % q.size;
    if (next_head == q.tail)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings", "SubmitTx: TX ring full for q",
                     static_cast<u64>(queue_id));
        diag::RecordErr(diag::Layer::Tx, "tx-ring-full", static_cast<u32>(::duetos::core::ErrorCode::Busy), queue_id,
                        q.head, q.tail);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
    }
    diag::RecordOk(diag::Layer::Tx, "tx-submit-intent", queue_id, frame_len, q.head);

    // Copy frame into the queue's scratch buffer.
    auto* dst = static_cast<u8*>(g_tx_scratch_dma[queue_id].buf.virt);
    for (u32 i = 0; i < frame_len; ++i)
        dst[i] = frame[i];
    mm::DmaSyncForDevice(g_tx_scratch_dma[queue_id].buf, 0, frame_len);

    // Build TFD entry at q.head pointing at the scratch buffer.
    auto* ring = static_cast<IwlTfd*>(q.virt_base);
    TfdEntrySet(ring[q.head], g_tx_scratch_dma[queue_id].buf.phys, frame_len);
    mm::DmaBuffer ring_view{q.dma_addr, q.virt_base, static_cast<u64>(q.size) * kIwlTfdBytes, mm::Zone::Dma32};
    mm::DmaSyncForDevice(ring_view, q.head * static_cast<u64>(kIwlTfdBytes), kIwlTfdBytes);

    // Advance head + ring the TX doorbell. HBUS_TARG_WRPTR encodes
    // (queue_id << 8) | new_wptr in a single 32-bit MMIO write.
    q.head = next_head;
    Mmio32Write(n, kHbusTargWrptr, (queue_id << 8) | q.head);
    ++q.doorbell_count;
    diag::RecordOk(diag::Layer::Tx, "tx-doorbell", queue_id, q.head, frame_len);

    // Completion polling lives in `IwlRingsPollTxCompletions` —
    // the IRQ handler / kernel poll thread calls it to advance
    // `tail` once the chip's per-queue read-pointer passes our
    // submitted head. Submit itself stays "fire-and-forget".
    return ::duetos::core::Result<void>{};
}

u32 IwlRingsApplyTxCompletions(IwlRingState* state, u32 queue_id, u32 chip_rdptr)
{
    if (state == nullptr || queue_id >= kIwlNumTxQueues || !state->initialized)
        return 0;
    IwlTxRing& q = state->tx_queues[queue_id];
    if (q.size == 0 || (q.size & (q.size - 1)) != 0 || q.head >= q.size || q.tail >= q.size)
        return 0;
    // Chip's RDPTR is 9-bit modular per iwl-prph.h; mask down to
    // our 256-entry ring index. `chip_rdptr == ~0u` is the canary
    // returned by Mmio32Read on a missing MMIO mapping — treat as
    // "no info" and bail without bumping any counters.
    if (chip_rdptr == 0xFFFFFFFFu)
        return 0;
    const u32 mask = q.size - 1; // q.size is 256 (power-of-two)
    const u32 chip = chip_rdptr & mask;
    // No outstanding TX → nothing to reclaim. Don't bump
    // stuck_polls either; a quiet ring isn't a stuck ring.
    if (q.head == q.tail)
    {
        diag::RecordOk(diag::Layer::Tx, "tx-poll-quiet", queue_id, q.head, q.tail);
        return 0;
    }
    // Walk tail → chip in ring order. Each step counts as one
    // reclaimed slot. If chip == tail (no progress since the last
    // poll), bump stuck_polls and return zero.
    if (chip == q.tail)
    {
        ++q.stuck_polls;
        diag::RecordOk(diag::Layer::Tx, "tx-poll-stuck", queue_id, q.head, q.stuck_polls);
        return 0;
    }
    // Reject out-of-window hardware read pointers: a hostile or wedged chip
    // reporting a rdptr outside (tail, head] must not falsely reclaim all
    // pending TX descriptors.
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
        q.tail = (q.tail + 1) & mask;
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

u32 IwlRingsServiceRx(NicInfo& n, IwlRingState* state)
{
    (void)n;
    if (state == nullptr || !state->initialized)
        return 0;
    // Without DMA pointers the ring is empty. Record one
    // service-cycle event and return 0.
    diag::RecordOk(diag::Layer::Rx, "rx-service-empty", 0, 0, 0);
    ++state->rx_ring.ring_advance_count;
    return 0;
}

// ---------------------------------------------------------------
// Singleton attachment for the watch-task TX/RX poll. v0 supports
// at most one iwlwifi NIC at a time; the future firmware-loader
// slice calls `IwlRingsActivate` after a successful microcode
// upload, and the existing `iwlwifi-watch` task calls
// `IwlRingsServicePending` on every tick to drain TX completions.
// ---------------------------------------------------------------
namespace
{
IwlRingState g_singleton_state{};
NicInfo* g_singleton_owner = nullptr;
} // namespace

::duetos::core::Result<void> IwlRingsActivate(NicInfo& n)
{
    if (g_singleton_owner == &n)
        return {}; // already attached to this NIC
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
    // No-op when this NIC isn't the singleton owner (either no
    // rings attached at all, or a different NIC owns them). The
    // common v0 path: firmware loader hasn't landed, no Activate
    // has been called, return 0 cheaply.
    if (g_singleton_owner != &n)
        return 0;
    u32 total = 0;
    for (u32 q = 0; q < kIwlNumTxQueues; ++q)
        total += IwlRingsPollTxCompletions(n, &g_singleton_state, q);
    // RX bookkeeping — currently a counter bump; will start
    // returning real frame counts when the RBD data path lands.
    (void)IwlRingsServiceRx(n, &g_singleton_state);
    return total;
}

void IwlRingsSelfTest()
{
    KLOG_TRACE_SCOPE("drivers/net/iwlwifi_rings", "IwlRingsSelfTest");
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings",
                "self-test: init + DMA-coherent ring alloc + teardown");
    NicInfo n{};
    n.mmio_virt = nullptr;
    IwlRingState s{};
    auto ir = IwlRingsInit(n, &s);
    KASSERT(ir.has_value(), "drivers/net/iwlwifi_rings", "rings-init failed");
    KASSERT(s.initialized, "drivers/net/iwlwifi_rings", "rings.initialized=false after init");
    KASSERT(s.tx_queues[0].size == kIwlTxRingSize, "drivers/net/iwlwifi_rings", "tx ring size wrong");
    KASSERT(s.rx_ring.size == kIwlRxRingSize, "drivers/net/iwlwifi_rings", "rx ring size wrong");
    // DMA buffers must actually be live now (was: 0/null until the
    // mm::AllocDmaCoherent slice landed).
    KASSERT(s.tx_queues[0].dma_addr != 0, "drivers/net/iwlwifi_rings", "tx[0] dma_addr=0 after init");
    KASSERT(s.tx_queues[0].virt_base != nullptr, "drivers/net/iwlwifi_rings", "tx[0] virt_base=null after init");
    KASSERT(s.rx_ring.dma_addr != 0, "drivers/net/iwlwifi_rings", "rx dma_addr=0 after init");
    KASSERT(s.rx_ring.virt_base != nullptr, "drivers/net/iwlwifi_rings", "rx virt_base=null after init");
    // Dma32 zone ceiling: every ring base must be <4 GiB so the
    // chip's 32-bit descriptor-pointer registers can address it.
    KASSERT(s.tx_queues[0].dma_addr < (4ULL * 1024 * 1024 * 1024), "drivers/net/iwlwifi_rings",
            "tx[0] phys above Dma32 ceiling");
    KASSERT(s.rx_ring.dma_addr < (4ULL * 1024 * 1024 * 1024), "drivers/net/iwlwifi_rings",
            "rx phys above Dma32 ceiling");

    // SubmitTx now succeeds: copies frame into per-queue scratch,
    // builds TFD at q.head, advances head, "rings" the doorbell
    // (no-op without mmio_virt). The IRQ handler / kernel poll
    // thread later calls IwlRingsPollTxCompletions to advance
    // `tail` once the chip reports progress.
    {
        const u8 dummy[16] = {0xDE, 0xAD, 0xBE, 0xEF};
        const u32 head_before = s.tx_queues[0].head;
        auto sr = IwlRingsSubmitTx(n, &s, 0, dummy, sizeof(dummy));
        KASSERT(sr.has_value(), "drivers/net/iwlwifi_rings", "submit must succeed once TFD-build is wired");
        KASSERT(s.tx_queues[0].head == (head_before + 1) % kIwlTxRingSize, "drivers/net/iwlwifi_rings",
                "head did not advance after submit");
        KASSERT(s.tx_queues[0].doorbell_count == 1, "drivers/net/iwlwifi_rings", "doorbell counter did not bump");

        // The TFD entry should point at queue 0's scratch buffer
        // with num_tbs=1 + len matching the request.
        auto* ring = static_cast<IwlTfd*>(s.tx_queues[0].virt_base);
        KASSERT(ring[head_before].num_tbs == 1, "drivers/net/iwlwifi_rings", "num_tbs not 1 after submit");
        const u16 packed = ring[head_before].tbs[0].hi_n_len;
        const u16 packed_len = static_cast<u16>((packed >> 4) & 0xFFFu);
        KASSERT(packed_len == sizeof(dummy), "drivers/net/iwlwifi_rings", "packed len in TFD wrong");

        // TX completion bookkeeping: at this point head=1, tail=0,
        // so the queue has 1 outstanding TFD. With no MMIO mapping
        // the live PollTxCompletions reads 0xFFFFFFFF and returns
        // 0 — verify the bookkeeping stays put. Then drive the
        // test seam directly with a synthesised chip read-pointer.
        KASSERT(s.tx_queues[0].head == 1, "drivers/net/iwlwifi_rings", "expected head=1 before completion poll");
        KASSERT(s.tx_queues[0].tail == 0, "drivers/net/iwlwifi_rings", "expected tail=0 before completion poll");
        KASSERT(IwlRingsPollTxCompletions(n, &s, 0) == 0, "drivers/net/iwlwifi_rings",
                "poll without MMIO must report zero reclaims");
        KASSERT(s.tx_queues[0].tail == 0, "drivers/net/iwlwifi_rings",
                "tail must not advance when chip returns no progress");
        // Apply with chip_rdptr == tail: stuck-poll path. tail
        // doesn't move; stuck_polls bumps to 1.
        KASSERT(IwlRingsApplyTxCompletions(&s, 0, 0) == 0, "drivers/net/iwlwifi_rings",
                "apply with rdptr==tail must reclaim nothing");
        KASSERT(s.tx_queues[0].stuck_polls == 1, "drivers/net/iwlwifi_rings", "stuck_polls did not bump");
        // Apply with chip_rdptr == 1 (chip has moved past our
        // submitted slot): one slot reclaimed, tail advances to 1,
        // stuck_polls clears.
        KASSERT(IwlRingsApplyTxCompletions(&s, 0, 1) == 1, "drivers/net/iwlwifi_rings",
                "apply with rdptr==1 must reclaim 1 slot");
        KASSERT(s.tx_queues[0].tail == 1, "drivers/net/iwlwifi_rings", "tail did not advance to 1");
        KASSERT(s.tx_queues[0].completion_count == 1, "drivers/net/iwlwifi_rings", "completion_count did not bump");
        KASSERT(s.tx_queues[0].stuck_polls == 0, "drivers/net/iwlwifi_rings", "stuck_polls did not clear");
        // Quiet ring: head == tail, apply must early-out without
        // bumping stuck_polls.
        const u32 stuck_before = s.tx_queues[0].stuck_polls;
        KASSERT(IwlRingsApplyTxCompletions(&s, 0, 1) == 0, "drivers/net/iwlwifi_rings",
                "quiet-ring apply must reclaim nothing");
        KASSERT(s.tx_queues[0].stuck_polls == stuck_before, "drivers/net/iwlwifi_rings",
                "quiet ring must not bump stuck_polls");
    }

    // Bad args: zero length + oversized length.
    KASSERT(!IwlRingsSubmitTx(n, &s, 0, reinterpret_cast<const u8*>(&s), 0).has_value(), "drivers/net/iwlwifi_rings",
            "zero-len submit must fail");
    KASSERT(!IwlRingsSubmitTx(n, &s, 0, reinterpret_cast<const u8*>(&s), 0x1000).has_value(),
            "drivers/net/iwlwifi_rings", "oversized submit must fail");

    KASSERT(IwlRingsServiceRx(n, &s) == 0, "drivers/net/iwlwifi_rings", "rx service should be empty");

    // RBD ring populated with monotonically-increasing buffer phys
    // addrs over a contiguous 1 MiB pool. RBD[i] - RBD[0] should be
    // exactly i × 4 KiB.
    {
        auto* rbd = static_cast<volatile u64*>(s.rx_ring.virt_base);
        const u64 base = rbd[0];
        KASSERT(base != 0, "drivers/net/iwlwifi_rings", "rbd[0] not populated");
        KASSERT(rbd[1] == base + kRxDataBufBytes, "drivers/net/iwlwifi_rings", "rbd[1] not contiguous with rbd[0]");
        KASSERT(rbd[kIwlRxRingSize - 1] == base + (kIwlRxRingSize - 1) * static_cast<u64>(kRxDataBufBytes),
                "drivers/net/iwlwifi_rings", "rbd[last] phys mismatch");
    }

    auto tr = IwlRingsTeardown(n, &s);
    KASSERT(tr.has_value(), "drivers/net/iwlwifi_rings", "teardown failed");
    KASSERT(!s.initialized, "drivers/net/iwlwifi_rings", "rings.initialized=true after teardown");
    KASSERT(s.tx_queues[0].dma_addr == 0, "drivers/net/iwlwifi_rings", "tx[0] dma_addr leaked after teardown");
    KASSERT(s.rx_ring.dma_addr == 0, "drivers/net/iwlwifi_rings", "rx dma_addr leaked after teardown");
    KLOG_INFO_A(::duetos::core::LogArea::Wireless, "drivers/net/iwlwifi_rings",
                "self-test OK (init + DMA + RBD pool + Dma32 ceiling + teardown verified)");
}

} // namespace duetos::drivers::net
