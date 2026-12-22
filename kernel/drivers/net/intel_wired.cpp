#include "drivers/net/intel_wired.h"

#include "debug/probes.h"
#include "diag/fma/ereport.h"
#include "drivers/net/net.h"
#include "drivers/net/nic_absent.h"
#include "drivers/net/wireless_watch.h"
#include "drivers/pci/pci.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "sched/sched.h"

namespace duetos::drivers::net
{
namespace
{

using namespace intel_wired_contract;

constexpr u32 kMaxIntelWired = 4u;

bool SameAddress(const pci::DeviceAddress& left, const pci::DeviceAddress& right)
{
    return left.bus == right.bus && left.device == right.device && left.function == right.function;
}

struct IntelWiredCtx
{
    DriverOperationGate operations{};
    pci::DeviceAddress address{};
    Generation generation = Generation::None;
    volatile u8* mmio = nullptr;
    u64 mmio_bytes = 0;
    // DP-20 DMA identity, attached by AllocateDmaStorage while BME is off;
    // the four buffers below are mapped in its domain. Non-owning registry
    // slot, released by ReleaseDmaStorage after the buffers are unmapped.
    mm::DmaDevice* dma_device = nullptr;
    mm::DmaBuffer rx_ring_dma{};
    mm::DmaBuffer tx_ring_dma{};
    mm::DmaBuffer rx_buf_dma{};
    mm::DmaBuffer tx_buf_dma{};
    AdvRxDesc* rx_ring = nullptr;
    AdvTxDesc* tx_ring = nullptr;
    u32 iface_index = 0;
    u16 device_id = 0;
    u16 pci_command_original = 0;
    bool pci_command_saved = false;
    bool mmio_ready = false;
    bool active = false;
    bool quarantined = false;
    bool gone = false;
    bool irq_gone_seen = false;
    bool msix_bound = false;
    LinkStatus link_status{};
    u64 irq_count = 0;
    // Cached MSI-X route survives NetShutdown/NetInit restarts so monotonic
    // kernel IRQ vectors and MSI-X table MMIO mappings are not leaked.
    bool msix_cached = false;
    pci::DeviceAddress msix_address{};
    u8 msix_vector = 0;
    pci::MsixRoute msix_route{};
};

IntelWiredCtx g_controllers[kMaxIntelWired]{};
u32 g_controller_count = 0;

bool MmioInBounds(const IntelWiredCtx& ctx, u32 offset)
{
    return ctx.mmio != nullptr && static_cast<u64>(offset) <= ctx.mmio_bytes &&
           ctx.mmio_bytes - static_cast<u64>(offset) >= sizeof(u32);
}

u32 Read32(const IntelWiredCtx& ctx, u32 offset)
{
    if (!MmioInBounds(ctx, offset))
        return kMmioGone;
    return *reinterpret_cast<volatile u32*>(ctx.mmio + offset);
}

void Write32(const IntelWiredCtx& ctx, u32 offset, u32 value)
{
    if (!MmioInBounds(ctx, offset))
        return;
    *reinterpret_cast<volatile u32*>(ctx.mmio + offset) = value;
}

bool IsGone(const IntelWiredCtx& ctx)
{
    return __atomic_load_n(&ctx.gone, __ATOMIC_ACQUIRE);
}

void MarkGone(IntelWiredCtx& ctx, u32 status_word, const char* where)
{
    if (__atomic_exchange_n(&ctx.gone, true, __ATOMIC_ACQ_REL))
        return;
    __atomic_store_n(&ctx.active, false, __ATOMIC_RELEASE);
    (void)DriverOperationGateClose(&ctx.operations);
    NetRegistryMarkOffline(ctx.iface_index);
    KLOG_WARN_2V("drivers/net/intel_wired", "controller vanished — marking offline (surprise-removal)", "iface",
                 ctx.iface_index, "status", status_word);
    KLOG_DEBUG_S("drivers/net/intel_wired", "device-gone detected at", "where", where);
    KBP_PROBE_V(::duetos::debug::ProbeId::kProbeFail, ctx.iface_index);
    ::duetos::diag::fma::EreportPost(::duetos::diag::fma::EreportClass::DriverFault,
                                     ::duetos::diag::fma::EreportSeverity::Critical, ctx.iface_index, status_word, 0,
                                     "drv.intel_wired");
}

bool LiveIdentityMatches(const pci::DeviceAddress& address, const NicInfo& nic)
{
    const u32 vd = pci::PciConfigRead32(address, 0x00);
    const u32 cr = pci::PciConfigRead32(address, 0x08);
    const u32 sub = pci::PciConfigRead32(address, 0x2C);
    return LiveIdentityMatchesProbed(vd, cr, sub, nic.vendor_id, nic.device_id, nic.revision_id,
                                     nic.subsystem_vendor_id, nic.subsystem_device_id, nic.subsystem_known);
}

bool UpdatePciCommand(const pci::DeviceAddress& address, u16 set_bits, u16 clear_bits)
{
    const u16 current = pci::PciConfigRead16(address, 0x04);
    const u16 desired =
        static_cast<u16>((static_cast<u32>(current) | static_cast<u32>(set_bits)) & ~static_cast<u32>(clear_bits));
    // Write zero into the upper 16-bit W1C PCI Status half so pending status
    // bits are never cleared unintentionally while toggling Command.
    pci::PciConfigWrite32(address, 0x04, static_cast<u32>(desired));
    const u16 observed = pci::PciConfigRead16(address, 0x04);
    return (observed & set_bits) == set_bits && (observed & clear_bits) == 0;
}

bool RestorePciCommandSafe(const pci::DeviceAddress& address, u16 original)
{
    const u16 desired = static_cast<u16>(static_cast<u32>(original) & ~static_cast<u32>(kPciCommandBusMaster));
    pci::PciConfigWrite32(address, 0x04, static_cast<u32>(desired));
    const u16 observed = pci::PciConfigRead16(address, 0x04);
    const u16 owned = kPciCommandMemorySpace | kPciCommandBusMaster;
    // An empty slot reads as ones, bus-master bit included.
    return (observed & owned) == (desired & owned) || PciFunctionAbsent(address);
}

void MaskDeviceInterrupts(IntelWiredCtx& ctx)
{
    if (!ctx.mmio_ready || IsGone(ctx))
        return;
    Write32(ctx, kRegImc, 0xFFFFFFFFu);
    (void)Read32(ctx, kRegIcr);
    if (ctx.generation == Generation::Igb || ctx.generation == Generation::Igc)
    {
        Write32(ctx, kRegEimc, 0xFFFFFFFFu);
        (void)Read32(ctx, kRegEicr);
    }
    if (ctx.msix_bound && ctx.msix_cached && ctx.msix_route.table_base != nullptr)
    {
        pci::PciMsixMaskEntry(ctx.msix_route.table_base, ctx.msix_route.table_size, ctx.msix_route.entry_index);
        pci::PciMsixFunctionMask(ctx.address);
    }
}

// Unmap + free every DMA buffer, then destroy the domain (the device is
// blocked fail-closed afterwards). A buffer whose unmap fails is leaked by
// FreeDmaCoherent rather than returned to the allocator.
void ReleaseDmaStorage(IntelWiredCtx& ctx)
{
    mm::FreeDmaCoherent(ctx.rx_buf_dma);
    mm::FreeDmaCoherent(ctx.tx_buf_dma);
    mm::FreeDmaCoherent(ctx.rx_ring_dma);
    mm::FreeDmaCoherent(ctx.tx_ring_dma);
    if (ctx.dma_device != nullptr)
    {
        mm::DmaDeviceDetach(ctx.dma_device);
        ctx.dma_device = nullptr;
    }
    ctx.rx_ring_dma = {};
    ctx.tx_ring_dma = {};
    ctx.rx_buf_dma = {};
    ctx.tx_buf_dma = {};
    ctx.rx_ring = nullptr;
    ctx.tx_ring = nullptr;
}

void FreeDmaAndClear(IntelWiredCtx& ctx)
{
    ReleaseDmaStorage(ctx);
    ctx.address = {};
    ctx.generation = Generation::None;
    ctx.mmio = nullptr;
    ctx.mmio_bytes = 0;
    ctx.iface_index = 0;
    ctx.device_id = 0;
    ctx.pci_command_original = 0;
    ctx.pci_command_saved = false;
    ctx.mmio_ready = false;
    __atomic_store_n(&ctx.active, false, __ATOMIC_RELEASE);
    ctx.quarantined = false;
    __atomic_store_n(&ctx.gone, false, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx.irq_gone_seen, false, __ATOMIC_RELEASE);
    ctx.msix_bound = false;
    ctx.link_status = {};
}

// Hard-IRQ handler: lock-free, log-free, acknowledges cause register only.
void HandleSlotIrq(u32 slot)
{
    if (slot >= kMaxIntelWired)
        return;
    IntelWiredCtx& ctx = g_controllers[slot];
    if (!ctx.mmio_ready || !__atomic_load_n(&ctx.active, __ATOMIC_ACQUIRE) || IsGone(ctx))
        return;
    const u32 cause = (ctx.generation == Generation::Igb || ctx.generation == Generation::Igc) ? Read32(ctx, kRegEicr)
                                                                                               : Read32(ctx, kRegIcr);
    if (StatusGone(cause))
    {
        __atomic_store_n(&ctx.irq_gone_seen, true, __ATOMIC_RELEASE);
        return;
    }
    if (cause != 0 && (ctx.generation == Generation::Igb || ctx.generation == Generation::Igc))
        Write32(ctx, kRegEicr, cause);
    __atomic_fetch_add(&ctx.irq_count, u64{1}, __ATOMIC_RELAXED);
}

void IntelWiredIrq0()
{
    HandleSlotIrq(0u);
}
void IntelWiredIrq1()
{
    HandleSlotIrq(1u);
}
void IntelWiredIrq2()
{
    HandleSlotIrq(2u);
}
void IntelWiredIrq3()
{
    HandleSlotIrq(3u);
}

constexpr arch::IrqHandler kSlotIrqHandlers[kMaxIntelWired] = {
    IntelWiredIrq0,
    IntelWiredIrq1,
    IntelWiredIrq2,
    IntelWiredIrq3,
};

// Claims the function's DMA identity (BME is off: IntelWiredBringUp cleared
// it before the first MMIO read and this scaffold never sets it) and
// allocates the rings and packet buffers mapped in it, then points every RX
// descriptor at its buffer. A failed attach refuses the bind. On any failure
// the caller's rollback (AbortBringUp -> ReleaseDmaStorage) unmaps what was
// mapped and detaches.
bool AllocateDmaStorage(IntelWiredCtx& ctx)
{
    const u64 rx_ring_bytes = static_cast<u64>(kRingSlots) * sizeof(AdvRxDesc);
    const u64 tx_ring_bytes = static_cast<u64>(kRingSlots) * sizeof(AdvTxDesc);
    const u64 buf_bytes = static_cast<u64>(kRingSlots) * kBufferBytes;

    auto dma_device = mm::DmaDeviceAttach(0, ctx.address.bus, ctx.address.device, ctx.address.function, "intel-wired");
    if (!dma_device)
    {
        KLOG_WARN_V("drivers/net/intel_wired", "DMA domain attach failed; controller not bound",
                    static_cast<u64>(dma_device.error()));
        return false;
    }
    ctx.dma_device = dma_device.value();

    auto rx_ring = mm::AllocDmaCoherent(*ctx.dma_device, rx_ring_bytes, mm::Zone::Dma32);
    if (!rx_ring)
        return false;
    ctx.rx_ring_dma = rx_ring.value();
    auto tx_ring = mm::AllocDmaCoherent(*ctx.dma_device, tx_ring_bytes, mm::Zone::Dma32);
    if (!tx_ring)
        return false;
    ctx.tx_ring_dma = tx_ring.value();
    auto rx_buf = mm::AllocDmaCoherent(*ctx.dma_device, buf_bytes, mm::Zone::Dma32);
    if (!rx_buf)
        return false;
    ctx.rx_buf_dma = rx_buf.value();
    auto tx_buf = mm::AllocDmaCoherent(*ctx.dma_device, buf_bytes, mm::Zone::Dma32);
    if (!tx_buf)
        return false;
    ctx.tx_buf_dma = tx_buf.value();
    ctx.rx_ring = static_cast<AdvRxDesc*>(ctx.rx_ring_dma.virt);
    ctx.tx_ring = static_cast<AdvTxDesc*>(ctx.tx_ring_dma.virt);

    if (!RingBaseValid(ctx.rx_ring_dma.phys, rx_ring_bytes) || !RingBaseValid(ctx.tx_ring_dma.phys, tx_ring_bytes))
        return false;

    for (u32 i = 0; i < kRingSlots; ++i)
    {
        ctx.rx_ring[i].pkt_addr = ctx.rx_buf_dma.phys + static_cast<u64>(i) * kBufferBytes;
        ctx.rx_ring[i].hdr_addr = 0;
        ctx.tx_ring[i] = {};
    }
    mm::DmaSyncForDevice(ctx.rx_ring_dma, 0, rx_ring_bytes);
    mm::DmaSyncForDevice(ctx.tx_ring_dma, 0, tx_ring_bytes);
    return true;
}

bool StageDescriptorRings(IntelWiredCtx& ctx)
{
    if (!AllocateDmaStorage(ctx))
        return false;
    const u64 rx_ring_bytes = static_cast<u64>(kRingSlots) * sizeof(AdvRxDesc);
    const u64 tx_ring_bytes = static_cast<u64>(kRingSlots) * sizeof(AdvTxDesc);

    // Program ring registers while RCTL=0, TCTL=0, and PCI BME=0 so hardware
    // cannot initiate DMA before a verified datapath activates the queues.
    Write32(ctx, kRegRctl, 0u);
    Write32(ctx, kRegTctl, 0u);

    const u32 rx_base = RxRingBaseOffset(ctx.generation);
    const u32 tx_base = TxRingBaseOffset(ctx.generation);
    Write32(ctx, rx_base + kRingOffDbal, static_cast<u32>(ctx.rx_ring_dma.phys));
    Write32(ctx, rx_base + kRingOffDbah, static_cast<u32>(ctx.rx_ring_dma.phys >> 32));
    Write32(ctx, rx_base + kRingOffDlen, static_cast<u32>(rx_ring_bytes));
    Write32(ctx, rx_base + kRingOffDhead, 0u);
    Write32(ctx, rx_base + kRingOffDtail, 0u);

    Write32(ctx, tx_base + kRingOffDbal, static_cast<u32>(ctx.tx_ring_dma.phys));
    Write32(ctx, tx_base + kRingOffDbah, static_cast<u32>(ctx.tx_ring_dma.phys >> 32));
    Write32(ctx, tx_base + kRingOffDlen, static_cast<u32>(tx_ring_bytes));
    Write32(ctx, tx_base + kRingOffDhead, 0u);
    Write32(ctx, tx_base + kRingOffDtail, 0u);
    return true;
}

void BindMsixScaffold(IntelWiredCtx& ctx, u32 slot)
{
    if (ctx.msix_cached && SameAddress(ctx.msix_address, ctx.address) && ctx.msix_route.table_base != nullptr)
    {
        pci::PciMsixMaskEntry(ctx.msix_route.table_base, ctx.msix_route.table_size, ctx.msix_route.entry_index);
        pci::PciMsixFunctionMask(ctx.address);
        ctx.msix_bound = true;
    }
    else
    {
        pci::MsixRoute route{};
        auto bound = pci::PciMsixBindSimple(ctx.address, 0, kSlotIrqHandlers[slot], &route);
        if (bound)
        {
            ctx.msix_cached = true;
            ctx.msix_address = ctx.address;
            ctx.msix_vector = bound.value();
            ctx.msix_route = route;
            ctx.msix_bound = true;
            // Keep entry masked while controller remains in BME-off scaffold state.
            pci::PciMsixMaskEntry(route.table_base, route.table_size, route.entry_index);
            pci::PciMsixFunctionMask(ctx.address);
        }
    }

    if (ctx.msix_bound && (ctx.generation == Generation::Igb || ctx.generation == Generation::Igc))
        Write32(ctx, kRegIvar0, EncodeIvar0RxTx(0u, true, 0u, true));
}

bool AbortBringUp(IntelWiredCtx& ctx, u32 saved_count)
{
    MaskDeviceInterrupts(ctx);
    if (ctx.pci_command_saved && !RestorePciCommandSafe(ctx.address, ctx.pci_command_original))
    {
        ctx.quarantined = true;
        return false;
    }
    FreeDmaAndClear(ctx);
    g_controller_count = saved_count;
    return false;
}

bool QuiesceOne(IntelWiredCtx& ctx)
{
    const bool was_active = __atomic_load_n(&ctx.active, __ATOMIC_ACQUIRE);
    if (!was_active && !ctx.quarantined && !ctx.pci_command_saved && !ctx.mmio_ready && ctx.rx_ring == nullptr &&
        ctx.tx_ring == nullptr)
        return true;

    __atomic_store_n(&ctx.active, false, __ATOMIC_RELEASE);
    (void)DriverOperationGateClose(&ctx.operations);
    for (u32 waited = 0; waited < 200u && DriverOperationGatePinCount(&ctx.operations) != 0u; ++waited)
        sched::SchedSleepTicks(1);
    if (DriverOperationGateIsOpen(&ctx.operations) || DriverOperationGatePinCount(&ctx.operations) != 0u)
    {
        ctx.quarantined = true;
        return false;
    }

    if (ctx.mmio_ready && !IsGone(ctx))
    {
        const u32 status = Read32(ctx, kRegStatus);
        if (StatusGone(status))
        {
            MarkGone(ctx, status, "quiesce");
        }
        else
        {
            MaskDeviceInterrupts(ctx);
            Write32(ctx, kRegRctl, 0u);
            Write32(ctx, kRegTctl, 0u);
            (void)Read32(ctx, kRegStatus);
        }
    }
    else
    {
        MaskDeviceInterrupts(ctx);
    }

    if (ctx.pci_command_saved && !RestorePciCommandSafe(ctx.address, ctx.pci_command_original))
    {
        ctx.quarantined = true;
        return false;
    }

    FreeDmaAndClear(ctx);
    return true;
}

} // namespace

bool IntelWiredBringUp(NicInfo& nic, u32 iface_index)
{
    const Generation gen = GenerationFromDeviceId(nic.device_id);
    if (gen == Generation::None || nic.vendor_id != kVendorIntel || nic.mmio_bar != 0u || nic.mmio_virt == nullptr ||
        !Bar0MatchesContract(gen, nic.mmio_phys, nic.mmio_size, false))
        return false;

    if (g_controller_count >= kMaxIntelWired)
    {
        KLOG_WARN_V("drivers/net/intel_wired", "controller slot limit reached; skipped", iface_index);
        return false;
    }

    pci::DeviceAddress candidate{};
    candidate.bus = nic.bus;
    candidate.device = nic.device;
    candidate.function = nic.function;
    if (!LiveIdentityMatches(candidate, nic))
        return false;

    const u32 saved_count = g_controller_count;
    const u32 slot = g_controller_count++;
    IntelWiredCtx& ctx = g_controllers[slot];
    if (ctx.quarantined || ctx.mmio_ready || __atomic_load_n(&ctx.active, __ATOMIC_ACQUIRE))
    {
        g_controller_count = saved_count;
        return false;
    }

    const u16 original_command = pci::PciConfigRead16(candidate, 0x04);
    ctx.address = candidate;
    ctx.pci_command_original = original_command;
    ctx.pci_command_saved = true;

    // Enable BAR0 memory decode while keeping Bus Master OFF before any MMIO read.
    if (!UpdatePciCommand(candidate, kPciCommandMemorySpace, kPciCommandBusMaster))
    {
        if (!RestorePciCommandSafe(candidate, original_command))
        {
            ctx.quarantined = true;
            return false;
        }
        FreeDmaAndClear(ctx);
        g_controller_count = saved_count;
        return false;
    }

    ctx.generation = gen;
    ctx.mmio = static_cast<volatile u8*>(nic.mmio_virt);
    ctx.mmio_bytes = nic.mmio_size;
    ctx.mmio_ready = true;
    ctx.iface_index = iface_index;
    ctx.device_id = nic.device_id;

    const u32 status = Read32(ctx, kRegStatus);
    if (StatusGone(status))
        return AbortBringUp(ctx, saved_count);

    // Mask interrupts before touching RAL/RAH or ring registers.
    MaskDeviceInterrupts(ctx);

    const u32 ral = Read32(ctx, kRegRal0);
    const u32 rah = Read32(ctx, kRegRah0);
    nic.mac_valid = DecodeMacFromRalRah(ral, rah, nic.mac);
    if (!nic.mac_valid)
    {
        for (u32 i = 0; i < 6; ++i)
            nic.mac[i] = 0;
    }

    ctx.link_status = DecodeStatus(gen, status);
    nic.link_up = ctx.link_status.link_up;
    nic.chip_id = status;
    nic.wireless_fw_state = NicInfo::WirelessFwState::NotApplicable;
    // Keep driver_online false until full datapath TX/RX is enabled; BAR0 probe,
    // ring scaffold, MSI-X route, health poll, and quiesce are active.
    nic.driver_online = false;

    if (!StageDescriptorRings(ctx))
        return AbortBringUp(ctx, saved_count);

    BindMsixScaffold(ctx, slot);

    if (!DriverOperationGateOpen(&ctx.operations))
        return AbortBringUp(ctx, saved_count);

    __atomic_store_n(&ctx.active, true, __ATOMIC_RELEASE);
    KLOG_INFO_S("drivers/net/intel_wired", "BAR0 probe and ring scaffold ready", "gen", GenerationName(gen));
    KLOG_INFO_2V("drivers/net/intel_wired", "link and MSI-X status", "speed_mbps", ctx.link_status.speed_mbps,
                 "msix_bound", ctx.msix_bound ? 1u : 0u);
    return true;
}

bool IntelWiredQuiesceAll()
{
    bool all_quiesced = true;
    for (u32 i = 0; i < g_controller_count; ++i)
    {
        if (!QuiesceOne(g_controllers[i]))
            all_quiesced = false;
    }
    if (all_quiesced)
        g_controller_count = 0;
    return all_quiesced;
}

void IntelWiredHealthPoll()
{
    for (u32 i = 0; i < g_controller_count; ++i)
    {
        IntelWiredCtx& ctx = g_controllers[i];
        if (__atomic_load_n(&ctx.irq_gone_seen, __ATOMIC_ACQUIRE))
        {
            MarkGone(ctx, kMmioGone, "irq-poll");
            continue;
        }
        if (IsGone(ctx) || !DriverOperationGateTryAcquire(&ctx.operations))
            continue;
        if (__atomic_load_n(&ctx.active, __ATOMIC_ACQUIRE) && ctx.mmio_ready)
        {
            const u32 status = Read32(ctx, kRegStatus);
            if (StatusGone(status))
            {
                MarkGone(ctx, status, "poll");
            }
            else
            {
                ctx.link_status = DecodeStatus(ctx.generation, status);
                NetRegistrySetLinkState(ctx.iface_index, ctx.link_status.link_up);
            }
        }
        (void)DriverOperationGateRelease(&ctx.operations);
    }
}

u32 IntelWiredCount()
{
    return g_controller_count;
}

bool IntelWiredStatusSnapshot(u32 slot, IntelWiredStatus* out)
{
    if (out == nullptr || slot >= g_controller_count)
        return false;
    const IntelWiredCtx& ctx = g_controllers[slot];
    if (!__atomic_load_n(&ctx.active, __ATOMIC_ACQUIRE))
        return false;
    out->active = true;
    out->link_up = ctx.link_status.link_up;
    out->full_duplex = ctx.link_status.full_duplex;
    out->msix_bound = ctx.msix_bound;
    out->device_id = ctx.device_id;
    out->iface_index = ctx.iface_index;
    out->speed_mbps = ctx.link_status.speed_mbps;
    out->irq_count = __atomic_load_n(&ctx.irq_count, __ATOMIC_RELAXED);
    out->generation = ctx.generation;
    return true;
}

} // namespace duetos::drivers::net
